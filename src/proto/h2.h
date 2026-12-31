/* A bounded, single-threaded HTTP/2 client over a caller-owned byte transport. */
#ifndef SUBSCALE_H2_H
#define SUBSCALE_H2_H
#include "base/byte_sink.h"
#include "proto/hpack.h"

#define H2_MAX_STREAMS 8
#define H2_FRAME_HEADER_SIZE 9
#define H2_FRAME_SIZE 16384
#define H2_TABLE_SIZE 4096
#define H2_REQUEST_SIZE 4096
#define H2_BUFFER_SIZE (2 * H2_FRAME_SIZE + H2_TABLE_SIZE + H2_REQUEST_SIZE)

/* end reports these when the peer says it did not process a stream. */
enum {
    H2_END_REFUSED = -2,
    H2_END_GOAWAY = -3
};

struct h2_request {
    const char *method, *path, *authority;
    const char *const *headers;
    const uint8_t *body;
    size_t bodylen;
};

struct h2_field {
    const char *name, *value;
    size_t name_len, value_len;
};

struct h2_cb {
    byte_sink_fn *write;
    void (*headers)(void *ctx, uint32_t sid, int status, const struct h2_field *field);
    void (*data)(void *ctx, uint32_t sid, const uint8_t *p, size_t n);
    void (*end)(void *ctx, uint32_t sid, int err);
};
/* What a response's content-length says about the DATA that follows it. */
enum h2_body_length {
    H2_LENGTH_EXACT,   /* exactly content_length bytes must arrive */
    H2_LENGTH_UNKNOWN, /* no usable content-length: the body is not counted */
    H2_LENGTH_HEAD     /* a HEAD response: content-length describes a body never sent */
};
struct h2_stream {
    uint32_t id, pending;
    int32_t send_window, recv_window;
    int status; /* the final response status; 0 until the final HEADERS arrive */
    enum h2_body_length length;
    uint64_t content_length, received;
};
/* Caller-owned storage. Only the HTTP/2 module uses these members. */
struct h2_conn {
    struct h2_cb cb;
    void *ctx;
    uint8_t *buf;
    struct hpack decoder;
    struct h2_stream streams[H2_MAX_STREAMS];
    uint32_t next_id, peer_streams, peer_window, goaway_last;
    int32_t send_window, recv_window;
    uint32_t continuation, ending;
    size_t frame_have, header_size;
    uint8_t frame_header[H2_FRAME_HEADER_SIZE];
    unsigned frame_header_have;
    int failed, settings_seen, goaway, header_end, block_status;
};

/* Returns nonzero unless the connection failed or received GOAWAY. */
static inline int h2_accepts_streams(const struct h2_conn *c)
{
    return !c->failed && !c->goaway;
}
/* Returns nonzero after receiving the peer's initial SETTINGS. */
static inline int h2_settings_seen(const struct h2_conn *c)
{
    return c->settings_seen;
}
/* Returns nonzero after receiving GOAWAY, even if streams are still draining. */
static inline int h2_goaway_received(const struct h2_conn *c)
{
    return c->goaway;
}

/* buf must remain live and hold H2_BUFFER_SIZE bytes. No allocations. Encoded
 * and decoded header blocks each have a 16 KiB budget (four bytes per decoded
 * field in addition to its name/value). Oversized blocks fail the connection.
 * write must synchronously write/copy all n bytes and return 0, or <0 on error.
 * Callbacks are not reentrant except data/end may call h2_consumed; byte and
 * header pointers expire on callback return. Any connection error is terminal.
 * Returns 0 on success or -1 on error. */
int h2_init(struct h2_conn *c, const struct h2_cb *cb, void *ctx, uint8_t *buf, size_t bufcap);
/* Returns an odd stream id or <0 without creating a stream when out of slots,
 * the 4 KiB encoded request-header frame budget or peer flow-control credit. Bodies
 * are never queued: bodylen must fit both current peer windows. Retry after
 * feeding WINDOW_UPDATE.
 * With body=NULL and bodylen>0, only headers are sent; use h2_send_data for the body.
 * Request headers must be lowercase HTTP/2 fields. The optional first header
 * pair may be :scheme, https; the default scheme is http for h2c. */
int h2_request(struct h2_conn *c, const struct h2_request *r);
/* Send a bodyless request on a freshly initialized connection. The encoded frame
 * must fit framecap (H2_FRAME_HEADER_SIZE through H2_REQUEST_SIZE). Returns -1
 * on encoding failure or the transport's write result, without ending the stream. */
int h2_request_first(struct h2_conn *c, const struct h2_request *r, size_t framecap);
/* Cancel an open stream and release its slot, reporting err=8 (CANCEL) through end.
 * May be called outside feed/callbacks; unknown/closed ids are a no-op.
 * Returns 0, or -1 if the transport has failed. */
int h2_cancel(struct h2_conn *c, uint32_t sid);
/* Send up to framecap or the available credit from this piece. When final is set,
 * END_STREAM goes on the last bytes of the piece, including an empty piece.
 * Returns bytes sent, zero if blocked or empty, or -1 on error. */
int h2_send_data(struct h2_conn *c, uint32_t sid, const uint8_t *body, size_t len, size_t framecap,
                 int final);
/* Accepts any fragmentation, including one byte at a time. in must not overlap
 * buf. Returns 0 or <0. */
int h2_feed(struct h2_conn *c, const uint8_t *in, size_t n);
/* Return credit for delivered data bytes.
 * Consume before end returns: stream state is released after that callback.
 * Invalid consumption or a write failure makes the connection terminal.
 * Returns no value. */
void h2_consumed(struct h2_conn *c, uint32_t sid, size_t n);
#endif
