/* Private to the HTTP/2 framing, request and response header implementation. */
#ifndef SUBSCALE_H2_INTERNAL_H
#define SUBSCALE_H2_INTERNAL_H
#include "proto/h2.h"
#include <stddef.h>
#include <stdint.h>

#define H2_LOCAL_WINDOW 65536
/* Buffer slices in order: inbound frame, header block, HPACK table, outbound frame. */
#define H2_AREA_BLOCK ((size_t)H2_FRAME_SIZE)
#define H2_AREA_TABLE (H2_AREA_BLOCK + H2_FRAME_SIZE)
#define H2_AREA_REQUEST (H2_AREA_TABLE + H2_TABLE_SIZE)

/* Frame types (RFC 9113 section 6). */
enum h2_frame_type {
    H2_TYPE_DATA,
    H2_TYPE_HEADERS,
    H2_TYPE_PRIORITY,
    H2_TYPE_RST_STREAM,
    H2_TYPE_SETTINGS,
    H2_TYPE_PUSH_PROMISE,
    H2_TYPE_PING,
    H2_TYPE_GOAWAY,
    H2_TYPE_WINDOW_UPDATE,
    H2_TYPE_CONTINUATION
};
/* Frame flag bits: their meaning depends on the frame type, so END_STREAM and ACK share a bit. */
enum {
    H2_FLAG_END_STREAM = 1,
    H2_FLAG_ACK = 1,
    H2_FLAG_END_HEADERS = 4,
    H2_FLAG_PADDED = 8,
    H2_FLAG_PRIORITY = 32
};
/* The error codes this client sends or acts on (RFC 9113 section 7). */
enum h2_error {
    H2_ERR_PROTOCOL = 1,
    H2_ERR_INTERNAL = 2,
    H2_ERR_FLOW_CONTROL = 3,
    H2_ERR_FRAME_SIZE = 6,
    H2_ERR_REFUSED_STREAM = 7,
    H2_ERR_CANCEL = 8,
    H2_ERR_COMPRESSION = 9
};
enum h2_settings_id {
    H2_SETTINGS_HEADER_TABLE_SIZE = 1,
    H2_SETTINGS_ENABLE_PUSH = 2,
    H2_SETTINGS_MAX_CONCURRENT_STREAMS = 3,
    H2_SETTINGS_INITIAL_WINDOW_SIZE = 4,
    H2_SETTINGS_MAX_FRAME_SIZE = 5
};
/* The open stream with this id, or NULL. */
struct h2_stream *h2_find_stream(struct h2_conn *c, uint32_t id);
/* p is disjoint from the request area or already after its frame header.
 * n is at most H2_REQUEST_SIZE - H2_FRAME_HEADER_SIZE. */
int h2_frame(struct h2_conn *c, enum h2_frame_type type, uint8_t flags, uint32_t sid,
             const uint8_t *p, size_t n);
/* Makes the connection terminal, ends open streams and returns -1. */
int h2_fail(struct h2_conn *c, enum h2_error err);
/* Writes one RST_STREAM frame. The caller owns stream cleanup. */
int h2_reset(struct h2_conn *c, uint32_t sid, enum h2_error code);
/* Ends stream s (err 0 for a clean end, checking its content-length) and frees its slot. */
void h2_finish(struct h2_conn *c, struct h2_stream *s, int err);
/* The header block of c->continuation is complete: decode it and apply it to the stream.
 * Returns 0 or an HTTP/2 error code. */
int h2_headers_done(struct h2_conn *c);

#endif
