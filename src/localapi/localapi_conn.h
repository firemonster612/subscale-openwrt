/* The LocalAPI server's connection table entry, shared by the server's files
 * (tools/checks/structure.py: LOCALAPI_SERVER). Handlers never include this: they hold the
 * request opaquely through localapi_internal.h (structure.py: localapi-opaque). */
#ifndef SUBSCALE_LOCALAPI_CONN_H
#define SUBSCALE_LOCALAPI_CONN_H
#include "base/loop.h"
#include "localapi/localapi_internal.h"
#include "prefs/ipn_prefs.h"
#include "proto/http1.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Each slot holds ordinary requests and up to 32 KiB of queued stream output.
 * The shared buffers cover a MaskedPrefs or Options request and a tab-indented
 * Prefs reply or status piece. */
enum {
    LOCALAPI_BODY_INLINE = 16 * 1024,
    LOCALAPI_OUT_INLINE = 32 * 1024,
    LOCALAPI_BODY_MAX = IPN_PREFS_JSON + 2048,
    LOCALAPI_OUT_MAX = IPN_PREFS_INDENTED + 1024 > LOCALAPI_OUT_INLINE ? IPN_PREFS_INDENTED + 1024
                                                                       : LOCALAPI_OUT_INLINE
};

/* net/http sends a body that ends within its 2048-byte buffer with a
 * Content-Length and chunks a longer one. Framing it later inserts at most a
 * head, a chunk size and a CRLF. */
enum {
    LOCALAPI_CHUNK_SIZE_MAX = 10,
    LOCALAPI_FRAME_MAX = LOCALAPI_HEAD_MAX + LOCALAPI_CHUNK_SIZE_MAX + 2
};

/* What a connection is doing. Only READING and RECEIVING parse input: clients do not
 * pipeline, so input during a pending or streaming response is ignored. localapi_conn_enter is
 * the only writer. */
enum localapi_mode {
    LOCALAPI_MODE_FREE,
    LOCALAPI_MODE_READING,
    LOCALAPI_MODE_HANDLING,
    LOCALAPI_MODE_DEFERRED,
    LOCALAPI_MODE_STREAMING,
    LOCALAPI_MODE_SUBSCRIBED,
    LOCALAPI_MODE_RECEIVING
};

/* One request: what its head said and what its handler keeps until it is answered. It is
 * cleared as a whole when the next request line arrives, so a deferred reply or a stream
 * still sees its own request. */
struct localapi_exchange {
    union {
        unsigned char bytes[LOCALAPI_STATE_MAX];
        uint64_t u64;
        void *ptr;
    } state;
    const struct localapi_route *route; /* path's row in localapi_routes, or NULL */
    const char *query_text; /* the raw query: query, or the front of body when it is longer */
    uint8_t foreign, body_overflow, head_only, upload_handled, invalid_reason, invalid_path;
    uint8_t denied; /* the route's method needs write permission the client lacks */
    uint8_t minor;  /* the request's HTTP/1.x: 1.0 gets no chunks and a close, as net/http */
    uint8_t form;   /* Content-Type: application/x-www-form-urlencoded */
    char method[8], path[880], query[LOCALAPI_QUERY_MAX];
    char reason[256];
};

struct localapi_req {
    uint64_t last_active;
    size_t body_off; /* the front of body that a query too long for exchange.query takes */
    size_t body_len, out_off, out_len, pending; /* pending: unframed body bytes at the end of out */
    localapi_piece_fn *next;                    /* LOCALAPI_MODE_STREAMING's source */
    const char *stream_type;
    localapi_upload_fn *upload;
    void (*cancel)(void *ctx); /* LOCALAPI_MODE_DEFERRED's cancellation */
    char *body, *out;
    size_t out_cap;
    struct loop_fd lf;
    struct http1 parser;
    uid_t uid;
    int file_fd;
    enum localapi_mode mode;
    uint8_t close_after, chunked, raw_stream, body_busy;
    uint8_t keep_body;    /* a deferred request still reads its body: wiped when it replies */
    uint8_t subscription; /* enum localapi_subscription of a stream */
#ifndef UTS_OMIT_REMOTECONFIG
    uint64_t remote_deadline;
#endif
    struct localapi_exchange exchange;
    char body_storage[LOCALAPI_BODY_INLINE];
    char out_storage[LOCALAPI_OUT_INLINE];
};

#ifndef UTS_OMIT_REMOTECONFIG
static inline uint64_t localapi_conn_deadline(const struct localapi_req *c)
{
    return c->remote_deadline ? c->remote_deadline : UINT64_MAX;
}
#else
static inline uint64_t localapi_conn_deadline(const struct localapi_req *c)
{
    (void)c;
    return UINT64_MAX;
}
#endif

static inline int localapi_conn_remote(const struct localapi_req *c)
{
    return localapi_conn_deadline(c) != UINT64_MAX;
}

/* Steps c to next: the one writer of c->mode. */
void localapi_conn_enter(struct localapi_req *c, enum localapi_mode next);

/* localapi_reply.c's output buffer and heads, which localapi_stream.c frames streams with. */
/* Moves unsent output to the front; returns the free space after it. */
size_t localapi_room(struct localapi_req *c);
/* Releases the shared output buffer after it drains or its connection closes. */
void localapi_release_output(struct localapi_req *c);
/* Inserts s in front of the last n queued bytes; -1 if it does not fit. */
int localapi_insert(struct localapi_req *c, size_t n, const char *s, size_t k);
/* A reply head; length < 0 means chunked, and status 204 has no body headers. */
size_t localapi_head(const struct localapi_req *c, char h[LOCALAPI_HEAD_MAX], unsigned status,
                     const char *type, long length);
/* Puts the head in front of the last n queued bytes, the whole body, which a HEAD reply drops. */
void localapi_frame_body(struct localapi_req *c, unsigned status, const char *type, size_t n);
/* Queues a text/plain error reply. */
void localapi_error_body(struct localapi_req *c, unsigned status, const char *msg);
/* Whether a handler's reply has a request to answer. */
int localapi_replying(const struct localapi_req *r);

/* localapi_ipnserver.c: ipnserver's checks and replies before LocalAPI's, in its order;
 * returns 1 when it replied, 0 for a LocalAPI request. */
int localapi_ipnserver(struct localapi_req *c);
/* Keeps the first bytes of X-Tailscale-Reason, ignoring a cut-off base64 group; -1 if the
 * value is not base64. */
int localapi_decode_reason(struct localapi_req *c, const char *value);
/* A text/plain http.Error without LocalAPI's headers, as ipnserver and the foreign check send. */
void localapi_reply_plain(struct localapi_req *c, unsigned status, const char *msg);

/* Serves fd as uid's client in the free slot c; -1 if the loop refuses it. */
int localapi_conn_open(struct localapi_req *c, int fd, uid_t uid);
/* Closes the connection and frees its slot, cancelling a deferred reply. */
void localapi_conn_close(struct localapi_req *c);
/* Queues bytes; -1 if they do not fit behind what is still unsent. */
int localapi_queue(struct localapi_req *c, const char *s, size_t n);
/* Sends queued output, and pulls a stream's next pieces as it drains. */
void localapi_flush(struct localapi_req *c);
#endif
