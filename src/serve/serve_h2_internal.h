/* State shared by Serve's HTTP/2 session and its request and response adapters. */
#ifndef SUBSCALE_SERVE_H2_INTERNAL_H
#define SUBSCALE_SERVE_H2_INTERNAL_H
#include "serve/serve_h2.h"
#include "serve/serve_http_internal.h"
#include <nghttp2/nghttp2.h>
#include <stddef.h>
#include <stdint.h>

enum {
    SERVE_H2_SESSIONS = 8,
    SERVE_H2_STREAMS = 16,
    SERVE_H2_WINDOW = 4096,
    SERVE_H2_HEADER_COST = 32,
    SERVE_H2_FIELDS = SERVE_HEAD_MAX / SERVE_H2_HEADER_COST,
    /* The SETTINGS_MAX_FRAME_SIZE we keep at its default. */
    SERVE_H2_FRAME_MAX = 16384,
    /* Until the peer acknowledges our window it may send NGHTTP2_INITIAL_WINDOW_SIZE bytes in
     * all, more than a stream's input holds. The rest waits in a buffer mapped while it holds
     * any, 3 bytes per DATA chunk. */
    SERVE_H2_EARLY = 64 * 1024,
    /* Queued SETTINGS and PING acknowledgements before the session fails as a flood. */
    SERVE_H2_ACKS = 32,
    /* The largest block nghttp2 may take while it decodes our input: the buffer for a Huffman
     * string of SERVE_HEAD_MAX encoded bytes, which it sizes at 8/5 of that, plus its header.
     * Go's decoder refuses longer strings too. */
    SERVE_H2_DECODE_MAX = SERVE_HEAD_MAX * 8 / 5 + 64
};
struct serve_h2_stream {
    struct serve_h2 *session;
    struct serve_http_conn *http;
    /* The response bytes serve_h2_write lent, which nghttp2 copies until lent_sent is
     * lent_len; the exchange keeps them in place until a later write reports them sent. */
    const uint8_t *lent;
    /* The response trailers as "name\0value\0" pairs, kept after the exchange closes. */
    char *trailers;
    /* Request bytes in input, delivered but not yet consumed, and waiting in the session's
     * early buffer. */
    uint8_t *input;
    int32_t id;
    uint32_t early, header_cost;
    uint16_t received, delivered, lent_len, lent_sent, trailers_len;
    uint8_t slot, request_end, request_chunked, final_chunk, response_head, response_end;
    /* The request head is complete and is dispatched after the receive batch; bodiless when
     * its HEADERS ended the stream. */
    uint8_t closed, head_ready, bodiless, expect_continue;
};
/* Where the peer's next frame header starts, to check its length before nghttp2 sees it. The
 * client's 24-byte connection preface comes before the first. */
enum {
    SERVE_H2_PREFACE = 24
};
struct serve_h2_frames {
    uint32_t skip, length;
    uint8_t have, oversized;
};
struct serve_h2_wire {
    struct serve_h2_arena *arena;
    nghttp2_session *wire;
    const uint8_t *output;
    size_t output_len;
    struct serve_h2_frames frames;
};
struct serve_h2 {
    struct serve_http_conn *front;
    struct serve_h2_wire io;
    struct serve_h2_stream *streams[SERVE_H2_STREAMS];
    /* SERVE_H2_EARLY bytes of [slot, length (2 bytes LE), bytes] records, or NULL. */
    uint8_t *early;
    size_t early_used;
    /* The highest stream the client opened, which a GOAWAY names. */
    int32_t last_id;
    /* closing: a connection error's GOAWAY ends the session, and nothing more is read. */
    uint8_t failed, closing, active;
};
int serve_h2_request_field(struct serve_h2_stream *s, const nghttp2_frame *frame, const char *name,
                           const char *value);
int serve_h2_request_head(struct serve_h2_stream *s);
int serve_h2_reset(struct serve_h2_stream *s, uint32_t error);
/* Keep a DATA chunk for s in arrival order. Returns 0, or -1 when the early buffer is full. */
int serve_h2_store(struct serve_h2_stream *s, const uint8_t *data, size_t len);
/* Move s's oldest early bytes into its input's free space. */
void serve_h2_refill(struct serve_h2_stream *s);
/* Unmap the session's early buffer and whatever it holds. */
void serve_h2_early_free(struct serve_h2 *h);
/* Discard s's early bytes. Returns how many there were. */
size_t serve_h2_discard(struct serve_h2_stream *s);
/* How many of the n bytes at data may reach nghttp2: all, unless a frame header in them
 * declares more than SERVE_H2_FRAME_MAX, which stops the scan for good. */
size_t serve_h2_frames_check(struct serve_h2_frames *f, const uint8_t *data, size_t n);
struct serve_h2_callbacks {
    nghttp2_on_begin_headers_callback begin_headers;
    nghttp2_on_header_callback2 header;
    nghttp2_on_frame_recv_callback frame_received;
    nghttp2_on_frame_send_callback frame_sent;
    nghttp2_on_frame_not_send_callback frame_unsent;
    nghttp2_on_data_chunk_recv_callback data_received;
    nghttp2_on_stream_close_callback stream_closed;
};
int serve_h2_wire_init(struct serve_h2_wire *io, const struct serve_h2_callbacks *callbacks,
                       void *user, int server);
int serve_h2_wire_settings(struct serve_h2_wire *io, uint32_t streams);
ssize_t serve_h2_receive(struct serve_h2_wire *io, const uint8_t *data, size_t len);
enum serve_step serve_h2_send(struct serve_h2_wire *io, struct serve_stream *s,
                              enum serve_side side);
nghttp2_nv *serve_h2_fields(void);
nghttp2_nv serve_h2_field(char *name, char *value);
int serve_h2_text_fields(char *line, size_t count);
int serve_h2_packed_fields(char *head, size_t len);
int serve_h2_submit_response(struct serve_http_conn *c, size_t count, uint8_t flags);
#endif
