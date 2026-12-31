/* Exercise DoH request replay through the HTTP/2 wire path. */
#include "../proto/h2_wire_fixture.h"
#include "../support/check.h"
#include "base/bytes.h"
#include "dns/dns_doh_internal.h"
#include "proto/hpack.h"
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static struct dns_doh_conn conn;
static const uint8_t wire[12] = {0x12, 0x34, 1};

static void done(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    (void)p;
    (void)n;
    CHECK(!"HTTP/2 callback must defer completion");
}

static void feed(enum h2_wire_type type, uint8_t flags, uint32_t sid, const uint8_t *p, size_t n)
{
    uint8_t frame[128];
    size_t len = h2_wire_put(frame, sizeof frame, (struct h2_wire_head){type, flags, sid}, p, n);
    CHECK(!dns_doh_http_feed(&conn, frame, len));
}

static void check_request(int fd, uint32_t sid)
{
    uint8_t p[512];
    ssize_t n = recv(fd, p, sizeof p, 0);
    CHECK(n >= (ssize_t)(H2_WIRE_HEADER_SIZE + sizeof wire));
    const uint8_t *data = p + n - sizeof wire - H2_WIRE_HEADER_SIZE;
    struct h2_wire_head head = h2_wire_head(data);
    CHECK(head.sid == sid && head.type == H2_WIRE_DATA && head.flags == H2_WIRE_END_STREAM);
    CHECK(!memcmp(data + H2_WIRE_HEADER_SIZE, wire, sizeof wire));
}

/* Queue the query and send it; returns it once its request is on the wire. */
static struct dns_doh_query *send_query(int fd, uint8_t answer[DNS_FWD_PACKET])
{
    struct dns_doh_query *q = &conn.queries[0];
    *q = (struct dns_doh_query){.wire = wire,
                                .len = sizeof wire,
                                .done = done,
                                .answer = answer,
                                .slot = DNS_DOH_SLOT_QUEUED};
    CHECK(!dns_doh_http_send(&conn));
    check_request(fd, q->sid);
    return q;
}
/* The server resets q's stream with code, and the client sends what follows. */
static void reset_query(struct dns_doh_query *q, enum h2_wire_error code)
{
    uint8_t p[4];
    put_be32(p, code);
    feed(H2_WIRE_RST_STREAM, H2_WIRE_NO_FLAGS, q->sid, p, sizeof p);
    CHECK(!dns_doh_http_send(&conn));
}
/* A refused stream is replayed once, on a new stream. */
static void refused_and_replayed(int fd, struct dns_doh_query *q)
{
    uint32_t sid = q->sid;
    reset_query(q, H2_WIRE_REFUSED_STREAM);
    CHECK(q->sid > sid && q->slot == DNS_DOH_SLOT_SENT);
    check_request(fd, q->sid);
}
/* The query ended as failed, and nothing more reached the server. */
static void failed(int fd, const struct dns_doh_query *q)
{
    uint8_t rest[64];
    CHECK(q->slot == DNS_DOH_SLOT_DONE && q->bad);
    CHECK(recv(fd, rest, sizeof rest, MSG_DONTWAIT) == -1);
}

static void refused_then_answered(int fd)
{
    uint8_t answer[DNS_FWD_PACKET];
    struct dns_doh_query *q = send_query(fd, answer);
    refused_and_replayed(fd, q);
    uint8_t headers[128] = {0x88}; /* :status 200 */
    struct hpack_buf out = {.p = headers, .used = 1, .cap = sizeof headers};
    CHECK(!hpack_encode(&out, "content-type", 12, "application/dns-message", 23));
    uint8_t reply[sizeof wire] = {0x12, 0x34, 0x81};
    feed(H2_WIRE_HEADERS, H2_WIRE_END_HEADERS, q->sid, headers, out.used);
    feed(H2_WIRE_DATA, H2_WIRE_END_STREAM, q->sid, reply, sizeof reply);
    CHECK(q->slot == DNS_DOH_SLOT_DONE && !q->bad && q->used == sizeof reply);
    CHECK(!memcmp(q->answer, reply, sizeof reply));
}
/* No third request after a second refusal. */
static void refused_twice(int fd)
{
    uint8_t answer[DNS_FWD_PACKET];
    struct dns_doh_query *q = send_query(fd, answer);
    refused_and_replayed(fd, q);
    reset_query(q, H2_WIRE_REFUSED_STREAM);
    failed(fd, q);
}
static void canceled(int fd)
{
    uint8_t answer[DNS_FWD_PACKET];
    struct dns_doh_query *q = send_query(fd, answer);
    reset_query(q, H2_WIRE_CANCEL);
    failed(fd, q);
}

int main(void)
{
    int pair[2];
    struct conn stream = {0};
    CHECK(!loop_init() && !socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
    CHECK(!conn_adopt(&stream, pair[0]));
    conn.io = &stream;
    /* Drive the decrypted HTTP stream and put writes directly on the test socket. */
    strcpy(conn.target.url, "http://localhost/dns-query");
    strcpy(conn.target.authority, "localhost");
    conn.target.path = 16;
    conn.target.plain = 1;
    memcpy(conn.tls.alpn, "h2", 2);
    conn.tls.alpn_len = 2;
    feed(H2_WIRE_SETTINGS, H2_WIRE_NO_FLAGS, 0, NULL, 0);
    refused_then_answered(pair[1]);
    refused_twice(pair[1]);
    canceled(pair[1]);
    conn_close(&stream);
    close(pair[1]);
    return 0;
}
