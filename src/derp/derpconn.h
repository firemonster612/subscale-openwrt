/* Caller-owned event-loop chain: TCP, optional TLS, HTTP upgrade, DERP. */
#ifndef SUBSCALE_DERPCONN_H
#define SUBSCALE_DERPCONN_H
#include "base/key.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "derp/derp_dial.h"
#include "proto/derp.h"
#include "proto/http1.h"
#include "proto/tls.h"
#include <stdint.h>
#include <sys/socket.h>
/* DERP regions connected at once; the build may lower it (make DERP_REGIONS=n). */
#ifndef DERPCONN_MAX
#define DERPCONN_MAX 4
#endif
_Static_assert(DERPCONN_MAX >= 1 && DERPCONN_MAX <= UINT16_MAX,
               "DERP_REGIONS must be between 1 and 65535");
enum {
    DERPCONN_TX_SIZE = 2048,
    /* A TLS record's header, content type and AEAD tag. */
    DERPCONN_TLS_OVERHEAD = 22,
    /* A generated packet goes out in records of at most this much plaintext. */
    DERPCONN_TLS_CHUNK = 1024,
    /* The records a send of DERPCONN_MAX_PACKET bytes may take (DERPCONN_TLS_RECORDS). */
    DERPCONN_MAX_RECORDS = 4,
    DERPCONN_MAX_PACKET =
        DERPCONN_TX_SIZE - DERP_SEND_HEADER - DERPCONN_MAX_RECORDS * DERPCONN_TLS_OVERHEAD,
    /* A node's port when it names none: HTTPS, or Go's debug HTTP mode for plain HTTP. */
    DERPCONN_PORT = 443,
    DERPCONN_PLAIN_PORT = 3340,
    DERPCONN_HTTP_ERROR_MAX = 1024, /* derphttp's maxErrBodyBytes */
    DERPCONN_PING_SIZE = 8,         /* a Ping's payload, which its Pong echoes */
    DERPCONN_CERT_HASH_SIZE = 32    /* a pinned certificate's SHA-256 (CertName "sha256-raw:") */
};
/* The TLS records a send of n packet bytes may take: the frame header, the key, then the
 * packet in DERPCONN_TLS_CHUNK pieces. */
#define DERPCONN_TLS_RECORDS(n) (((n) + DERPCONN_TLS_CHUNK - 1) / DERPCONN_TLS_CHUNK + 2)
_Static_assert(DERPCONN_TLS_RECORDS(DERPCONN_MAX_PACKET) <= DERPCONN_MAX_RECORDS,
               "a largest send's records fit the TX buffer");
/* Why a DERP connection failed: an errno from the socket, the resolver or a timeout, or a TLS_*
 * (proto/tls.h) or DERP_* (proto/derp.h) failure. Build and read one only with the functions
 * below, which alone know the encoding: an errno is positive, a protocol code negative, and
 * no failure 0, as the int this wraps always was. */
struct derpconn_error {
    int v;
};
static inline struct derpconn_error derpconn_error_none(void)
{
    return (struct derpconn_error){0};
}
static inline struct derpconn_error derpconn_error_system(int error)
{
    return (struct derpconn_error){error};
}
/* code is a TLS_* or DERP_* value, all negative. */
static inline struct derpconn_error derpconn_error_protocol(int code)
{
    return (struct derpconn_error){code};
}
static inline int derpconn_error_is_set(struct derpconn_error e)
{
    return e.v != 0;
}
static inline int derpconn_error_is_system(struct derpconn_error e)
{
    return e.v > 0;
}
/* The errno of a system failure, or the TLS_* or DERP_* code of a protocol one. */
static inline int derpconn_error_code(struct derpconn_error e)
{
    return e.v;
}
struct derp_node {
    const char *hostname, *ipv4, *ipv6, *certname, *roots, *ideal_node;
    uint16_t port; /* Zero selects DERPCONN_PORT, or DERPCONN_PLAIN_PORT in plain HTTP. */
    uint8_t insecure_for_tests, stun_only, plain_http;
};
static inline uint16_t derp_node_port(const struct derp_node *node)
{
    uint16_t standard = node->plain_http ? DERPCONN_PLAIN_PORT : DERPCONN_PORT;
    return node->port ? node->port : standard;
}
/* The DERP node's TLS policy. Options borrow the node's strings and hash. */
int derpconn_tls_options(struct tls_options *options, const struct derp_node *node,
                         uint8_t hash[DERPCONN_CERT_HASH_SIZE]);
/* A node's IPv4 or IPv6 field (family AF_INET or AF_INET6), as derphttp's shouldDialProto
 * reads it: empty looks the hostname up, a literal of the family is dialed, and anything
 * else (such as "none") turns the family off. */
static inline const char *derp_node_field(const struct derp_node *node, int family)
{
    return family == AF_INET6 ? node->ipv6 : node->ipv4;
}
static inline int derp_node_looks_up(const struct derp_node *node, int family)
{
    const char *text = derp_node_field(node, family);
    return !text || !*text;
}
struct derpconn_cb {
    void (*packet)(void *ctx, const struct node_public *src, const uint8_t *p, size_t n);
    void (*peer_gone)(void *ctx, const struct node_public *peer, uint8_t reason);
    void (*state)(void *ctx, int connected, struct derpconn_error error);
    void (*health)(void *ctx, const uint8_t *text, size_t n);
    void (*restarting)(void *ctx, uint32_t reconnect_ms, uint32_t try_ms);
    /* Optional access to ServerInfo, PeerPresent, Pong and KeepAlive. */
    void (*message)(void *ctx, const struct derp_frame *frame);
    /* Optional: RecvPackets over the 4 KiB frame buffer, streamed as derp.h's large. */
    void (*large)(void *ctx, const uint8_t *p, size_t n, size_t offset, size_t total);
    /* A packet accepted by the writer failed, possibly on a later socket event. */
    void (*packet_error)(void *ctx);
    /* Successful derphttp.Connect: ClientInfo has flushed, even if ServerInfo is pending. */
    void (*client_info_sent)(void *ctx);
    /* A diagnostic succeeds once ClientInfo is sent and captures rejected upgrades. */
    uint8_t probe;
    uint8_t track_tls_health;
};
struct derpconn_http {
    struct http1 parser;
    char status[HTTP1_LINE_MAX];
    uint8_t body[DERPCONN_HTTP_ERROR_MAX];
    size_t body_len;
    uint8_t rejected;
};
/* Fill exactly n packet bytes at offset; out NULL releases the producer. */
typedef void derpconn_producer(void *ctx, uint8_t *out, size_t n, size_t offset);
struct outproxy_stream;
struct derpconn {
    struct derp derp; /* first: its box stream's 16-byte alignment pads least here */
    struct loop_fd stream;
    struct loop_timer timer;
    struct derp_node node;
    struct derpconn_cb cb;
    void *ctx;
    struct tls_conn tls;
    const struct outproxy *proxy;
    struct outproxy_stream *proxy_stream;
    size_t tx_start, tx_end, tx_remaining;
    derpconn_producer *produce;
    void *produce_ctx;
    size_t produce_size, produce_offset;
    uint64_t tokens, rate_time; /* Token bucket in thousandths of one byte. */
    struct derpconn_error error;
    uint8_t state; /* enum derpconn_state, in derpconn_internal.h */
    /* A receive callback is on the stack: a send failure it causes waits in error, and a close
     * in CLOSING, until the feed returns, so TLS unwinds before its buffer is wiped. In any
     * state from HANDSHAKE, so it stays beside state; stream_ready alone writes it. */
    uint8_t feeding, dial_failed;
    uint8_t packet_pending;
    uint8_t note_preferred; /* enum opt_bool: a NotePreferred waiting for the TX buffer */
    uint8_t cert_hash[DERPCONN_CERT_HASH_SIZE];
    /* Buffers are deliberately last: start never touches unused BSS pages. */
    uint8_t tls_buffer[TLS_BUFFER_SIZE];
    uint8_t tx_buffer[DERPCONN_TX_SIZE];
    /* DNS/dialing, HTTP upgrade, and DERP assembly never overlap. */
    union {
        struct derp_dial dial;
        struct derpconn_http http;
        uint8_t frame_buffer[4096];
    };
};
_Static_assert(sizeof(struct derpconn_http) <= sizeof(((struct derpconn *)0)->frame_buffer),
               "HTTP upgrade errors fit in the existing DERP frame storage");
/* Returns the captured rejection until the connection restarts, or NULL. */
const struct derpconn_http *derpconn_upgrade_error(const struct derpconn *c);
/* A diagnostic dial or greeting failure, or NULL for other failures. */
const char *derpconn_error_detail(const struct derpconn *c, char *out, size_t cap);
/* Zero-initialize once, after loop_init/resolve_init. Node strings are borrowed
 * for the connection lifetime. Callbacks may send or close, but must not feed the
 * connection. A close from a callback delivers no further callback and takes effect
 * when the feed returns. A disconnect reaches state(0, error) with
 * an error that is set, system or protocol. Reconnect policy, including Restarting hints, is the caller's.
 * Do not restart until derpconn_busy is false. start returns -1/EBUSY meanwhile. */
int derpconn_start(struct derpconn *c, const struct derp_node *node,
                   const struct node_private *node_priv, const struct derpconn_cb *cb, void *ctx);
/* Whether c cannot start yet: its DNS lookup is out, open or closed, or a callback closed it
 * and its feed has not returned. */
int derpconn_busy(const struct derpconn *c);
/* The local address of the connected socket; -1 before one connected. */
int derpconn_local_address(const struct derpconn *c, struct netaddr *local);
/* Returns 0, or -1 with errno. Packets larger than DERPCONN_MAX_PACKET fail
 * with EMSGSIZE. EAGAIN drops the packet without accepting any part of it.
 * Only the remainder of one in-flight frame is retained across socket stalls;
 * there is no packet queue. EIO is a writer failure for this packet. If a previous
 * packet fails while it drains, the new packet is refused with ENOTCONN.
 * ServerInfo's token bucket silently drops over-limit packets, matching Go. */
int derpconn_send(struct derpconn *c, const struct node_public *dst, const uint8_t *pkt, size_t n);
/* Stream one generated packet through the unchanged TX buffer. The producer
 * remains owned until released, including after backpressure or close. EAGAIN
 * refuses a new packet while another frame is pending. */
int derpconn_send_large(struct derpconn *c, const struct node_public *dst, size_t n,
                        derpconn_producer *produce, void *ctx);
/* Like send, these require the connected callback first. A NotePreferred that cannot be
 * queued waits, the latest one only, and goes out when the TX buffer drains. */
int derpconn_note_preferred(struct derpconn *c, int preferred);
int derpconn_ping(struct derpconn *c, const uint8_t data[DERPCONN_PING_SIZE]);
void derpconn_close(struct derpconn *c);
const struct node_public *derpconn_server_key(const struct derpconn *c);
#endif
