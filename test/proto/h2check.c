#define _POSIX_C_SOURCE 200809L
/* Real-socket HTTP/2 exercise client against Go's server; summaries contain no cryptographic
 * code. */
#include "h2check.h"
#include "../support/check.h"
#include "../support/memory.h"
#include "base/fmt.h"
#include "proto/h2.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static struct client client;
uint8_t h2check_buffer[H2_BUFFER_SIZE];
static uint8_t body[30000];

/* Paths the Go server answers (harness/check/h2check.go). */
static const char *const paths[PATH_COUNT] = {
    [PATH_STREAM] = "/stream",
    [PATH_SMALL] = "/small",
    [PATH_BIG] = "/big",
    [PATH_ECHO] = "/echo",
    [PATH_TRAILERS] = "/trailers",
    [PATH_PING] = "/ping",
    [PATH_BAD_LENGTH] = "/badlength",
    [PATH_OVERLONG] = "/overlong",
    [PATH_GOAWAY] = "/goaway",
};

static int frame_is(const uint8_t *p, size_t n, uint8_t type, uint8_t flags)
{
    if (n < H2_WIRE_HEADER_SIZE)
        return 0;
    struct h2_wire_head head = h2_wire_head(p);
    return head.type == type && head.flags == flags;
}

static int transport(void *ctx, const uint8_t *p, size_t n)
{
    struct client *c = ctx;
    if (c->fail_write)
        return -1;
    /* Each frame arrives in one write. */
    if (frame_is(p, n, H2_WIRE_PING, H2_WIRE_ACK))
        c->ping_acks++;
    if (frame_is(p, n, H2_WIRE_SETTINGS, H2_WIRE_ACK))
        c->settings_acks++;
    if (c->fd < 0) {
        if (n <= sizeof c->written - c->written_n) {
            memcpy(c->written + c->written_n, p, n);
            c->written_n += n;
        }
        return 0;
    }
    while (n) {
        ssize_t sent = write(c->fd, p, n);
        if (sent < 0 && errno == EINTR)
            continue;
        if (sent <= 0)
            return -1;
        p += sent;
        n -= (size_t)sent;
    }
    return 0;
}

static struct result *result(struct client *c, uint32_t sid)
{
    for (size_t i = 0; i < PATH_COUNT; i++)
        if (c->results[i].sid == sid)
            return &c->results[i];
    c->bad = 1;
    return NULL;
}

static void headers(void *ctx, uint32_t sid, int status, const struct h2_field *field)
{
    (void)field;
    struct result *r = result(ctx, sid);
    if (r) {
        r->headers++;
        r->status = status;
    }
}

static void data(void *ctx, uint32_t sid, const uint8_t *p, size_t n)
{
    struct client *c = ctx;
    struct result *r = result(c, sid);
    if (!r)
        return;
    for (size_t i = 0; i < n; i++)
        r->sum += p[i];
    r->length += n;
    if (!c->consume_at_end)
        h2_consumed(&c->conn, sid, n);
}

static void end(void *ctx, uint32_t sid, int err)
{
    struct client *c = ctx;
    struct result *r = result(c, sid);
    if (r) {
        r->ended++;
        r->err = err;
    }
    if (r && c->consume_at_end) {
        c->fail_write = 1;
        h2_consumed(&c->conn, sid, r->length);
    }
}

static int receive(struct client *c)
{
    uint8_t in[4096];
    ssize_t n;
    do {
        n = read(c->fd, in, sizeof in);
    } while (n < 0 && errno == EINTR);
    if (n <= 0)
        return -1;
    /* Every frame boundary is exercised at every byte, including Huffman data. */
    for (ssize_t i = 0; i < n; i++)
        if (h2_feed(&c->conn, in + i, 1))
            return -1;
    return 0;
}

int h2check_request(struct client *c, enum request_path path, const char *authority)
{
    static const char *const hdrs[] = {"content-type", "application/octet-stream", NULL};
    const struct h2_request req = {.method = path == PATH_ECHO ? "POST" : "GET",
                                   .path = paths[path],
                                   .authority = authority,
                                   .headers = hdrs,
                                   .body = path == PATH_ECHO ? body : NULL,
                                   .bodylen = path == PATH_ECHO ? sizeof body : 0};
    int id = h2_request(&c->conn, &req);
    if (id < 0)
        return -1;
    c->results[path].sid = (uint32_t)id;
    return 0;
}

/* The cases below run in order against the Go server, each on the connection the one before
 * left. A failed check aborts with the case's name. */
static void connect_loopback(struct client *c, const struct h2_cb *cb, const char *port)
{
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons((uint16_t)atoi(port))};
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    c->fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(c->fd >= 0);
    CHECK(!connect(c->fd, (struct sockaddr *)&addr, sizeof addr));
    CHECK(!h2_init(&c->conn, cb, c, h2check_buffer, sizeof h2check_buffer));
    while (!h2_settings_seen(&c->conn))
        CHECK(!receive(c));
}

/* Refusal must not create a stream or send a partial oversized body. */
static void refuses_oversized_body(struct client *c, const char *authority)
{
    uint32_t next = c->conn.next_id;
    const struct h2_request oversized = {.method = "POST",
                                         .path = paths[PATH_ECHO],
                                         .authority = authority,
                                         .body = body,
                                         .bodylen = (size_t)c->conn.send_window + 1};
    CHECK(h2_request(&c->conn, &oversized) < 0);
    CHECK_INT(c->conn.next_id, next);
}

static int streams_ended(const struct client *c, enum request_path end)
{
    for (enum request_path i = PATH_STREAM; i < end; i++)
        if (!c->results[i].ended)
            return 0;
    return 1;
}

/* Every path before /goaway, all in flight at once. */
static void concurrent_streams(struct client *c, const char *authority)
{
    for (size_t i = 0; i < sizeof body; i++)
        body[i] = (uint8_t)(i * 17 + 3);
    for (enum request_path i = PATH_STREAM; i < PATH_GOAWAY; i++)
        CHECK_ROW(paths[i], !h2check_request(c, i, authority));
    while (!streams_ended(c, PATH_GOAWAY))
        CHECK(!receive(c));
}

/* The server answers /goaway and then sends GOAWAY, after which no request may start. */
static void goaway_after_response(struct client *c, const char *authority)
{
    CHECK(!h2check_request(c, PATH_GOAWAY, authority));
    while (!c->results[PATH_GOAWAY].ended || !h2_goaway_received(&c->conn))
        CHECK(!receive(c));
    const struct h2_request after_goaway = {
        .method = "GET", .path = paths[PATH_SMALL], .authority = authority};
    CHECK(h2_request(&c->conn, &after_goaway) < 0);
}

static void connection_acks(const struct client *c)
{
    CHECK(c->ping_acks);
    CHECK(c->settings_acks);
    CHECK(!c->bad); /* No callback named an unknown stream. */
}

/* One line per path, which the harness compares with Go's client. */
static void print_summaries(const struct client *c)
{
    for (enum request_path i = PATH_STREAM; i < PATH_COUNT; i++) {
        const struct result *r = &c->results[i];
        CHECK_ROW(paths[i], r->ended == 1);
        int want_error = i == PATH_BAD_LENGTH || i == PATH_OVERLONG;
        CHECK_ROW(paths[i], r->err == (want_error ? H2_WIRE_PROTOCOL_ERROR : H2_WIRE_NO_ERROR));
        char out[160];
        size_t n = want_error ? fmt(out, sizeof out, "%s stream error\n", paths[i])
                              : fmt(out, sizeof out, "%s %zu %zu %zu %zu\n", paths[i],
                                    (size_t)r->status, r->headers, r->length, (size_t)r->sum);
        CHECK_ROW(paths[i], write(STDOUT_FILENO, out, n) == (ssize_t)n);
    }
}

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    signal(SIGPIPE, SIG_IGN);
    alarm(15);
    struct client *c = &client;
    const struct h2_cb cb = {.write = transport, .headers = headers, .data = data, .end = end};
    const char *port = argv[1]; /* Also the :authority of every request. */
    h2check_frame_cases(c, &cb);
    connect_loopback(c, &cb, port);
    refuses_oversized_body(c, port);
    concurrent_streams(c, port);
    goaway_after_response(c, port);
    connection_acks(c);
    print_summaries(c);
    close(c->fd);
    fd_printf(STDERR_FILENO, "h2check sizeof_conn=%zu buffer=%u\n", sizeof(struct h2_conn),
              (unsigned)H2_BUFFER_SIZE);
    (void)test_memory_report();
    return 0;
}
