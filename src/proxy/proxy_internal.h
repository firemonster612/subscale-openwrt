/* Share the outbound proxies' bounded sessions and protocol transitions. */
#ifndef SUBSCALE_PROXY_INTERNAL_H
#define SUBSCALE_PROXY_INTERNAL_H
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include "base/stream.h"
#include "conn/conn.h"
#include "proxy/proxy.h"
#include "proxy/socks5.h"
enum {
    PROXY_CONNECTIONS = 8,
    PROXY_PENDING_DIALS = 4,
    PROXY_UDP_TARGETS = 16,
    /* Steps or datagrams one readiness event handles before yielding to the others. */
    PROXY_BATCH = 16
};
enum proxy_protocol {
    PROXY_SOCKS = 1,
    PROXY_HTTP = 2,
    PROXY_MUX = 3
};
/* A client's lifecycle; proxy_enter is the only writer, and proxy_successors in proxy.c holds
 * its steps. The dial's deadline fires only in DIAL; unit_proxy_lifecycle takes the steps the
 * protocol tests do not. */
enum proxy_stage {
    PROXY_FREE,
    /* A listener serving both protocols waits for the client's first byte. */
    PROXY_DETECT,
    PROXY_GREETING,
    PROXY_AUTH,
    PROXY_REQUEST,
    PROXY_HTTP_HEAD,
    PROXY_DIAL,
    /* Sending the handshake's reply; c->next is the stage after it. */
    PROXY_REPLY,
    PROXY_RELAY,
    PROXY_UDP,
    /* The reply ended the handshake: close the client. */
    PROXY_FINISH
};
/* The two sides of a client's relay. During the handshake buffer[PROXY_CLIENT] holds what
 * the client sent and buffer[PROXY_TARGET] proxy_handshake_out's bytes; once relaying,
 * buffer[side] holds the bytes read from side[side]. */
enum proxy_side {
    PROXY_CLIENT,
    PROXY_TARGET
};
struct proxy_client {
    struct conn_splice relay;
    struct loop_timer timer;
    struct loop_fd udp;
    struct resolve_result addresses;
    struct netaddr peer, udp_peer;
    enum proxy_stage stage, next;
    unsigned candidate;
    struct socks5_addr dst;
    uint8_t socks, connect, pending, udp_open;
};
/* The bytes the handshake sends: a reply to the client, or the rewritten request head that
 * proxy_http_request builds before moving it in front of the client's body. They live in
 * the target side's relay buffer, which is free until the relay starts: nothing is read
 * from the target before then, and write_reply leaves the buffer empty when it moves on. */
static inline struct stream_buffer *proxy_handshake_out(struct proxy_client *c)
{
    return &c->relay.buffer[PROXY_TARGET];
}
/* The config proxy_start last took; its credentials are never NULL. */
const struct proxy_config *proxy_current_config(void);
void proxy_accept(int fd, enum proxy_protocol protocol, const struct netaddr *peer);
int proxy_pending_take(uint8_t *pending);
void proxy_pending_drop(uint8_t *pending);
void proxy_dials_wake(void);
void proxy_connections_close(void);
/* Step c to next; aborts unless proxy_successors allows the step. */
void proxy_enter(struct proxy_client *c, enum proxy_stage next);
void proxy_reply(struct proxy_client *c, enum proxy_stage next);
void proxy_resolve(const struct socks5_addr *dst, resolve_cb cb, void *ctx);
void proxy_resolve_cancel(void *ctx);
int proxy_address(struct socks5_addr *dst, const char *text, uint16_t default_port);
void proxy_dial(struct proxy_client *c);
/* Close c's target and answer the client as the reference does when the target never
 * answered: SOCKS5's general failure, CONNECT's 500, or an absolute request's empty 502. */
void proxy_dial_failed(struct proxy_client *c);
/* Start a waiting dial, or return -1 when it must keep waiting. */
int proxy_dial_start(struct proxy_client *c);
/* Consumes a complete head and rewrites absolute HTTP requests for the origin.
 * Returns 1, 0 for more bytes, or -1 for an invalid/oversize request. */
int proxy_http_request(struct proxy_client *c);
int proxy_udp_start(struct proxy_client *c);
void proxy_udp_close(struct proxy_client *c);
#endif
