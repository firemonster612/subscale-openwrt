/* HTTP/2 frames as RFC 9113 lays them out, built and read by name, for any test that feeds
 * frames to the code under test or checks what it wrote. The numbers come from the RFC rather
 * than from src/proto/h2, so a wrong constant there fails the test. */
#ifndef SUBSCALE_TEST_H2_WIRE_FIXTURE_H
#define SUBSCALE_TEST_H2_WIRE_FIXTURE_H
#include "../support/check.h"
#include "base/bytes.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Frame types (RFC 9113 section 6). */
enum h2_wire_type {
    H2_WIRE_DATA = 0,
    H2_WIRE_HEADERS = 1,
    H2_WIRE_RST_STREAM = 3,
    H2_WIRE_SETTINGS = 4,
    H2_WIRE_PING = 6,
    H2_WIRE_GOAWAY = 7,
    H2_WIRE_WINDOW_UPDATE = 8,
    H2_WIRE_CONTINUATION = 9
};
/* Frame flags; each type gives the bit its own meaning. */
enum h2_wire_flag {
    H2_WIRE_NO_FLAGS = 0,
    H2_WIRE_END_STREAM = 1, /* DATA, HEADERS */
    H2_WIRE_ACK = 1,        /* SETTINGS, PING */
    H2_WIRE_END_HEADERS = 4,
    H2_WIRE_PADDED = 8
};
/* Error codes (section 7) carried by RST_STREAM and GOAWAY. */
enum h2_wire_error {
    H2_WIRE_NO_ERROR = 0,
    H2_WIRE_PROTOCOL_ERROR = 1,
    H2_WIRE_INTERNAL_ERROR = 2,
    H2_WIRE_REFUSED_STREAM = 7,
    H2_WIRE_CANCEL = 8
};
enum {
    H2_WIRE_HEADER_SIZE = 9, /* section 4.1: 24-bit length, type, flags, stream id */
    /* Settings (section 6.5.2), and a new stream's send window before any SETTINGS. */
    H2_WIRE_SETTINGS_ENABLE_PUSH = 2,
    H2_WIRE_SETTINGS_INITIAL_WINDOW_SIZE = 4,
    H2_WIRE_DEFAULT_INITIAL_WINDOW = 65535
};
/* A frame header's fields after its payload length. */
struct h2_wire_head {
    uint8_t type, flags;
    uint32_t sid;
};
/* A frame read whole from one buffer. */
struct h2_wire_frame {
    struct h2_wire_head head;
    const uint8_t *payload;
    size_t len;
};
/* Not a frame type (section 6 leaves 0xff unassigned): what h2_wire_frame reads from bytes
 * that are not exactly one frame, such as the connection preface. */
enum {
    H2_WIRE_NOT_A_FRAME = 0xff
};

/* Writes the frame with payload p (n bytes) into out, which holds cap bytes; returns its
 * length. */
static inline size_t h2_wire_put(uint8_t *out, size_t cap, struct h2_wire_head head,
                                 const uint8_t *p, size_t n)
{
    CHECK(cap >= H2_WIRE_HEADER_SIZE && n <= cap - H2_WIRE_HEADER_SIZE);
    out[0] = (uint8_t)(n >> 16);
    out[1] = (uint8_t)(n >> 8);
    out[2] = (uint8_t)n;
    out[3] = head.type;
    out[4] = head.flags;
    put_be32(out + 5, head.sid);
    if (n)
        memcpy(out + H2_WIRE_HEADER_SIZE, p, n);
    return H2_WIRE_HEADER_SIZE + n;
}
/* The header of the frame at p, which holds at least H2_WIRE_HEADER_SIZE bytes. */
static inline struct h2_wire_head h2_wire_head(const uint8_t *p)
{
    return (struct h2_wire_head){p[3], p[4], be32(p + 5) & 0x7fffffff};
}
/* The frame that p (n bytes) holds exactly, as one write of a sender that writes a frame at a
 * time carries it; type H2_WIRE_NOT_A_FRAME for anything else. */
static inline struct h2_wire_frame h2_wire_frame(const uint8_t *p, size_t n)
{
    if (n < H2_WIRE_HEADER_SIZE ||
        ((size_t)p[0] << 16 | (size_t)p[1] << 8 | p[2]) != n - H2_WIRE_HEADER_SIZE)
        return (struct h2_wire_frame){.head.type = H2_WIRE_NOT_A_FRAME};
    return (struct h2_wire_frame){h2_wire_head(p), p + H2_WIRE_HEADER_SIZE,
                                  n - H2_WIRE_HEADER_SIZE};
}
#endif
