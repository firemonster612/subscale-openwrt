/* HTTP/2 frame-level cases: hand-built frames fed byte by byte to a connection with no
 * socket, for what ordinary HTTP handlers cannot ask Go's server to send. */
#include "../support/check.h"
#include "base/bytes.h"
#include "h2check.h"
#include <string.h>

/* HPACK (RFC 7541) static table entries: 8 is ":status: 200", 16 is
 * "accept-encoding: gzip, deflate". A literal without indexing spells out "x: y". */
#define HPACK_STATUS_200 0x88
#define HPACK_ACCEPT_ENCODING 0x90
static const uint8_t status_200[] = {HPACK_STATUS_200};
static const uint8_t trailer_x_y[] = {0, 1, 'x', 1, 'y'};

static int feed_bytewise(struct client *c, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (h2_feed(&c->conn, p + i, 1))
            return -1;
    return 0;
}

static int inject(struct client *c, uint8_t type, uint8_t flags, uint32_t sid, const uint8_t *p,
                  size_t n)
{
    uint8_t f[H2_WIRE_HEADER_SIZE + 128];
    return feed_bytewise(c, f,
                         h2_wire_put(f, sizeof f, (struct h2_wire_head){type, flags, sid}, p, n));
}

/* RST_STREAM's payload: the error code. */
static const uint8_t *rst_payload(uint8_t out[4], enum h2_wire_error code)
{
    put_be32(out, code);
    return out;
}

static void fresh(struct client *c, const struct h2_cb *cb)
{
    memset(c, 0, sizeof *c);
    c->fd = -1;
    CHECK(!h2_init(&c->conn, cb, c, h2check_buffer, sizeof h2check_buffer));
    CHECK(!inject(c, H2_WIRE_SETTINGS, H2_WIRE_NO_FLAGS, 0, NULL, 0));
}

static void settings_push(struct client *c, const struct h2_cb *cb)
{
    c->fd = -1;
    /* Servers may send ENABLE_PUSH = 0 (RFC 9113 6.5.2) but no other value. One setting is a
     * 16-bit identifier and a 32-bit value. */
    uint8_t push_on[6] = {0, H2_WIRE_SETTINGS_ENABLE_PUSH},
            push_off[6] = {0, H2_WIRE_SETTINGS_ENABLE_PUSH};
    put_be32(push_on + 2, 1);
    put_be32(push_off + 2, 0);
    CHECK(!h2_init(&c->conn, cb, c, h2check_buffer, sizeof h2check_buffer));
    CHECK(inject(c, H2_WIRE_SETTINGS, H2_WIRE_NO_FLAGS, 0, push_on, sizeof push_on));
    CHECK(!h2_init(&c->conn, cb, c, h2check_buffer, sizeof h2check_buffer));
    CHECK(!inject(c, H2_WIRE_SETTINGS, H2_WIRE_NO_FLAGS, 0, push_off, sizeof push_off));
}

static void continuation_across_requests(struct client *c)
{
    CHECK(!h2check_request(c, PATH_STREAM, "test"));
    static const uint8_t two_fields[] = {HPACK_ACCEPT_ENCODING, HPACK_ACCEPT_ENCODING};
    uint8_t continuation[H2_WIRE_HEADER_SIZE + sizeof two_fields];
    size_t n = h2_wire_put(continuation, sizeof continuation,
                           (struct h2_wire_head){H2_WIRE_CONTINUATION, H2_WIRE_END_HEADERS, 1},
                           two_fields, sizeof two_fields);
    CHECK(!inject(c, H2_WIRE_HEADERS, H2_WIRE_NO_FLAGS, 1, status_200, sizeof status_200));
    CHECK(!h2_feed(&c->conn, continuation, n - 1));
    CHECK(!h2check_request(c, PATH_SMALL, "test"));
    CHECK(!h2_feed(&c->conn, continuation + n - 1, 1));
    CHECK_INT(c->results[PATH_STREAM].status, 200);
    CHECK_INT(c->results[PATH_STREAM].headers, 3);
}

static void receive_trailers(struct client *c)
{
    CHECK(!h2check_request(c, PATH_STREAM, "test"));
    CHECK(!inject(c, H2_WIRE_HEADERS, H2_WIRE_END_HEADERS, 1, status_200, sizeof status_200));
    CHECK(!inject(c, H2_WIRE_HEADERS, H2_WIRE_END_HEADERS | H2_WIRE_END_STREAM, 1, trailer_x_y,
                  sizeof trailer_x_y));
    CHECK_INT(c->results[PATH_STREAM].headers, 2);
    CHECK_INT(c->results[PATH_STREAM].ended, 1);
    CHECK_INT(c->results[PATH_STREAM].err, 0);
}

static void receive_cancel(struct client *c)
{
    CHECK(!h2check_request(c, PATH_SMALL, "test"));
    uint8_t code[4];
    CHECK(!inject(c, H2_WIRE_RST_STREAM, H2_WIRE_NO_FLAGS, 3, rst_payload(code, H2_WIRE_CANCEL),
                  sizeof code));
    CHECK_INT(c->results[PATH_SMALL].ended, 1);
    CHECK_INT(c->results[PATH_SMALL].err, H2_WIRE_CANCEL);
}

static void receive_goaway(struct client *c)
{
    CHECK(!h2check_request(c, PATH_BIG, "test") && !h2check_request(c, PATH_ECHO, "test"));
    /* The last stream the server will answer is 5, the first of the two requests. */
    uint8_t goaway[8];
    put_be32(goaway, 5);
    put_be32(goaway + 4, H2_WIRE_NO_ERROR);
    CHECK(!inject(c, H2_WIRE_GOAWAY, H2_WIRE_NO_FLAGS, 0, goaway, sizeof goaway));
    CHECK_INT(c->results[PATH_BIG].ended, 0);
    CHECK_INT(c->results[PATH_ECHO].ended, 1);
    CHECK_INT(c->results[PATH_ECHO].err, H2_END_GOAWAY);
    CHECK(!inject(c, H2_WIRE_HEADERS, H2_WIRE_END_HEADERS | H2_WIRE_END_STREAM, 5, status_200,
                  sizeof status_200));
    CHECK_INT(c->results[PATH_BIG].ended, 1);
    CHECK_INT(c->results[PATH_BIG].err, 0);
    CHECK(h2check_request(c, PATH_TRAILERS, "test") < 0);
}

static void ping_interrupts_headers(struct client *c, const struct h2_cb *cb)
{
    fresh(c, cb);
    CHECK(!h2check_request(c, PATH_STREAM, "test"));
    CHECK(!inject(c, H2_WIRE_HEADERS, H2_WIRE_NO_FLAGS, 1, status_200, sizeof status_200));
    static const uint8_t ping[8] = {0};
    CHECK(inject(c, H2_WIRE_PING, H2_WIRE_NO_FLAGS, 0, ping, sizeof ping));
    CHECK_INT(c->results[PATH_STREAM].ended, 1);
    CHECK(c->results[PATH_STREAM].err);
}

static void invalid_header_index(struct client *c, const struct h2_cb *cb)
{
    fresh(c, cb);
    CHECK(!h2check_request(c, PATH_STREAM, "test"));
    static const uint8_t invalid[] = {HPACK_STATUS_200, 0x80}; /* Index zero after a valid field. */
    CHECK(inject(c, H2_WIRE_HEADERS, H2_WIRE_END_HEADERS | H2_WIRE_END_STREAM, 1, invalid,
                 sizeof invalid));
    CHECK_INT(c->results[PATH_STREAM].headers, 0);
    CHECK_INT(c->results[PATH_STREAM].ended, 1);
    CHECK(c->results[PATH_STREAM].err);
}

static void rejects_padded_data(struct client *c, const struct h2_cb *cb)
{
    fresh(c, cb);
    CHECK(!h2check_request(c, PATH_STREAM, "test"));
    CHECK(!inject(c, H2_WIRE_HEADERS, H2_WIRE_END_HEADERS, 1, status_200, sizeof status_200));
    /* Padding is never parsed: a PADDED DATA frame fails the connection. Pad length 2. */
    static const uint8_t padded[] = {2, 'a', 'b', 'c', 0, 0};
    CHECK(inject(c, H2_WIRE_DATA, H2_WIRE_PADDED, 1, padded, sizeof padded));
    CHECK_INT(c->results[PATH_STREAM].length, 0);
    CHECK_INT(c->results[PATH_STREAM].ended, 1);
    CHECK(c->results[PATH_STREAM].err);
}

static void consume_during_end(struct client *c, const struct h2_cb *cb)
{
    fresh(c, cb);
    c->consume_at_end = 1;
    CHECK(!h2check_request(c, PATH_STREAM, "test"));
    CHECK(!inject(c, H2_WIRE_HEADERS, H2_WIRE_END_HEADERS, 1, status_200, sizeof status_200));
    CHECK(inject(c, H2_WIRE_DATA, H2_WIRE_END_STREAM, 1, (const uint8_t *)"x", 1));
    CHECK_INT(c->results[PATH_STREAM].ended, 1);
}

/* Invalid lengths and bodyless exemptions. Check the reset on the wire and that a
 * second stream remains usable. */
static void content_lengths(struct client *c, const struct h2_cb *cb)
{
    static const struct {
        const char *method, *status, *length;
        int err;
    } lengths[] = {
        {"GET", "200", "invalid", H2_WIRE_PROTOCOL_ERROR},
        {"GET", "200", "9223372036854775808", H2_WIRE_PROTOCOL_ERROR},
        {"GET", "200", "3", H2_WIRE_PROTOCOL_ERROR},
        {"HEAD", "200", "3", H2_WIRE_NO_ERROR},
        {"GET", "204", "3", H2_WIRE_NO_ERROR},
        {"GET", "304", "3", H2_WIRE_NO_ERROR},
    };
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        fresh(c, cb);
        const struct h2_request req = {
            .method = lengths[i].method, .path = "/", .authority = "test"};
        CHECK_INT(h2_request(&c->conn, &req), 1);
        c->results[PATH_STREAM].sid = 1;
        CHECK(!h2check_request(c, PATH_SMALL, "test"));
        uint8_t block[128];
        struct hpack_buf out = {.p = block, .cap = sizeof block};
        CHECK(!hpack_encode(&out, ":status", 7, lengths[i].status, 3));
        CHECK(!hpack_encode(&out, "content-length", 14, lengths[i].length,
                            strlen(lengths[i].length)));
        c->written_n = 0;
        CHECK(!inject(c, H2_WIRE_HEADERS, H2_WIRE_END_HEADERS | H2_WIRE_END_STREAM, 1, block,
                      out.used));
        CHECK_INT(c->results[PATH_STREAM].ended, 1);
        CHECK_INT(c->results[PATH_STREAM].err, lengths[i].err);
        if (lengths[i].err) {
            uint8_t code[4], reset[H2_WIRE_HEADER_SIZE + sizeof code];
            size_t n = h2_wire_put(reset, sizeof reset,
                                   (struct h2_wire_head){H2_WIRE_RST_STREAM, H2_WIRE_NO_FLAGS, 1},
                                   rst_payload(code, H2_WIRE_PROTOCOL_ERROR), sizeof code);
            CHECK(c->written_n == n && !memcmp(c->written, reset, n));
        }
        CHECK(!inject(c, H2_WIRE_HEADERS, H2_WIRE_END_HEADERS | H2_WIRE_END_STREAM, 3, status_200,
                      sizeof status_200));
        CHECK_INT(c->results[PATH_SMALL].ended, 1);
        CHECK_INT(c->results[PATH_SMALL].err, 0);
    }
}

void h2check_frame_cases(struct client *c, const struct h2_cb *cb)
{
    settings_push(c, cb);
    continuation_across_requests(c);
    fresh(c, cb);
    receive_trailers(c);
    receive_cancel(c);
    receive_goaway(c);
    ping_interrupts_headers(c, cb);
    invalid_header_index(c, cb);
    rejects_padded_data(c, cb);
    consume_during_end(c, cb);
    content_lengths(c, cb);
    memset(c, 0, sizeof *c);
}
