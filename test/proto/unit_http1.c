/* HTTP/1 response framing checks. */
#include "../support/check.h"
#include "base/fmt.h"
#include "proto/http1.h"
#include <stdio.h>
#include <string.h>

struct sink {
    uint8_t data[9000];
    size_t n;
    unsigned calls;
};
static int collect(void *ctx, const uint8_t *p, size_t n)
{
    struct sink *s = ctx;
    CHECK(s->n + n <= sizeof s->data);
    memcpy(s->data + s->n, p, n);
    s->n += n;
    s->calls++;
    return 0;
}
static void test_http(void)
{
    static const struct {
        const char *wire, *body;
        unsigned status;
    } cases[] = {
        {"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", "abc", 200},
        {"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n"
         "1;x=y\r\na\r\n2\r\nbc\r\n0\r\nX-Trailer: yes\r\n\r\n",
         "abc", 200},
        {"HTTP/1.0 200 OK\r\n\r\nabc", "abc", 200},
        {"HTTP/1.1 204 No Content\r\n\r\n", "", 204}};
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        for (unsigned split = 0; split < 2; split++) {
            struct http1 p;
            struct sink out = {0};
            http1_init(&p, 0, collect, &out);
            size_t n = strlen(cases[i].wire), pos = 0;
            int ret = HTTP1_MORE;
            while (pos < n) {
                size_t used, take = split ? 1 : n - pos;
                ret = http1_feed(&p, (const uint8_t *)cases[i].wire + pos, take, &used);
                CHECK(ret >= 0 && used == take);
                pos += used;
            }
            if (ret == HTTP1_MORE) {
                size_t used;
                ret = http1_feed(&p, 0, 0, &used);
            }
            CHECK(ret == HTTP1_DONE && p.status == cases[i].status);
            CHECK(out.n == strlen(cases[i].body) && !memcmp(out.data, cases[i].body, out.n));
        }
    }
    const char *bad[] = {"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n",
                         "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\n",
                         "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\naX",
                         "HTTP/1.1 200 OK\n\n"};
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        struct http1 p;
        size_t used;
        http1_init(&p, 0, 0, 0);
        CHECK(http1_feed(&p, (const uint8_t *)bad[i], strlen(bad[i]), &used) == HTTP1_ERROR);
        CHECK(http1_feed(&p, 0, 0, &used) == HTTP1_ERROR);
    }
    struct http1 p;
    size_t used;
    http1_init(&p, 0, 0, 0);
    const char *incomplete = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n";
    CHECK(http1_feed(&p, (const uint8_t *)incomplete, strlen(incomplete), &used) == HTTP1_MORE);
    CHECK(http1_feed(&p, 0, 0, &used) == HTTP1_ERROR);
}
struct request {
    char method[8], path[64], host[32];
    struct sink body;
};
static int request_header(void *ctx, const char *name, const char *value)
{
    struct request *r = ctx;
    if (!strcmp(name, ":method"))
        fmt(r->method, sizeof r->method, "%s", value);
    else if (!strcmp(name, ":path"))
        fmt(r->path, sizeof r->path, "%s", value);
    else if (!strcmp(name, "host"))
        fmt(r->host, sizeof r->host, "%s", value);
    return 0;
}
static int request_body(void *ctx, const uint8_t *p, size_t n)
{
    return collect(&((struct request *)ctx)->body, p, n);
}
/* Requests as Go's client sends them: no body without framing, then keep-alive. */
static void test_request(void)
{
    const char *wire =
        "GET /localapi/v0/status?peers=false HTTP/1.1\r\nHost: local-tailscaled.sock\r\n\r\n"
        "PATCH /localapi/v0/prefs HTTP/1.1\r\nTransfer-Encoding: "
        "chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
    static struct request r;
    struct http1 p;
    size_t used, n = strlen(wire);
    http1_init_request(&p, request_header, request_body, &r);
    CHECK(http1_feed(&p, (const uint8_t *)wire, n, &used) == HTTP1_DONE);
    CHECK(!strcmp(r.method, "GET") && !strcmp(r.path, "/localapi/v0/status?peers=false"));
    CHECK(!strcmp(r.host, "local-tailscaled.sock") && r.body.n == 0 && p.minor == 1);
    size_t first = used;
    http1_init_request(&p, request_header, request_body, &r);
    CHECK(http1_feed(&p, (const uint8_t *)wire + first, n - first, &used) == HTTP1_DONE &&
          first + used == n);
    CHECK(!strcmp(r.method, "PATCH") && !strcmp(r.path, "/localapi/v0/prefs"));
    CHECK(r.body.n == 2 && !memcmp(r.body.data, "{}", 2));
    static const char old[] = "GET / HTTP/1.0\r\n\r\n";
    http1_init_request(&p, 0, 0, 0);
    CHECK(http1_feed(&p, (const uint8_t *)old, sizeof old - 1, &used) == HTTP1_DONE && !p.minor);
    char status[32];
    CHECK(http1_status_line(status, sizeof status, 0, 404) == 24 &&
          !memcmp(status, "HTTP/1.0 404 Not Found\r\n", 24));
    CHECK(!http1_status_line(status, 24, 0, 404));
    const char *bad[] = {"GET /x\r\n\r\n", "GET  /x HTTP/1.1\r\n\r\n", "G(T /x HTTP/1.1\r\n\r\n",
                         "GET /x HTTP/2\r\n\r\n"};
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        http1_init_request(&p, 0, 0, 0);
        CHECK(http1_feed(&p, (const uint8_t *)bad[i], strlen(bad[i]), &used) == HTTP1_ERROR);
    }
}
/* http1_request: the head with Content-Length, then the body; never a chunked body. */
static void test_request_write(void)
{
    struct sink out = {0};
    static const struct http1_header h[] = {{"Accept", "*/*"}};
    const struct http1_request request = {
        .method = "POST", .target = "/x", .host = "peer", .headers = h, .count = 1, .length = 4};
    CHECK(!http1_request(&request, (const uint8_t *)"body", collect, &out));
    static const char want[] =
        "POST /x HTTP/1.1\r\nHost: peer\r\nAccept: */*\r\nContent-Length: 4\r\n\r\nbody";
    CHECK(out.n == sizeof want - 1 && !memcmp(out.data, want, out.n));
    const struct http1_request chunked = {
        .method = "POST", .target = "/x", .host = "peer", .length = -1};
    CHECK(http1_request(&chunked, NULL, collect, &out) == -1);
}
static void test_stream_write(void)
{
    struct sink out = {0};
    const struct http1_request request = {
        .method = "PUT", .target = "/v0/put/a", .host = "peer", .length = -1};
    CHECK(!http1_write_head(&request, collect, &out));
    CHECK(!http1_write_chunk(collect, &out, (const uint8_t *)"abc", 3));
    CHECK(!http1_write_chunk(collect, &out, NULL, 0));
    static const char expected[] = "PUT /v0/put/a HTTP/1.1\r\nHost: peer\r\n"
                                   "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    CHECK(out.n == sizeof expected - 1 && !memcmp(out.data, expected, out.n));
    char frame[16] = "abc";
    CHECK(http1_chunk_frame(frame, 3, sizeof frame) == 8 && !memcmp(frame, "3\r\nabc\r\n", 8));
    CHECK(http1_chunk_frame(frame, 0, sizeof frame) == 5 && !memcmp(frame, "0\r\n\r\n", 5));
    CHECK(!http1_chunk_frame(frame, 3, 7) && http1_chunk_frame(frame, 3, 8) == 8);
}
static void test_head_response(void)
{
    const char *wire =
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3000\r\n\r\n";
    struct http1 p;
    struct sink out = {0};
    http1_init(&p, NULL, collect, &out);
    p.no_body = 1;
    size_t used;
    CHECK(http1_feed(&p, (const uint8_t *)wire, strlen(wire), &used) == HTTP1_DONE);
    CHECK(used == strlen(wire) && !out.n && p.status == 200);
}

static int long_target(void *ctx, const char *name, const char *value)
{
    (void)ctx;
    if (!strcmp(name, ":path")) {
        CHECK(strlen(value) == 3001);
        CHECK(value[0] == '/' && value[3000] == 'Z');
    }
    return 0;
}

static void test_long_target(void)
{
    char storage[4096], wire[3100];
    memcpy(wire, "POST /", 6);
    memset(wire + 6, 'Z', 3000);
    const char *tail = " HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc";
    memcpy(wire + 3006, tail, strlen(tail));
    size_t size = 3006 + strlen(tail);
    struct sink out = {0};
    struct http1 parser;
    http1_init_request(&parser, long_target, collect, &out);
    parser.target_line = storage;
    parser.target_cap = sizeof storage;
    for (size_t i = 0; i < size; i++) {
        size_t used;
        int result = http1_feed(&parser, (const uint8_t *)wire + i, 1, &used);
        CHECK(used == 1 && result == (i + 1 == size ? HTTP1_DONE : HTTP1_MORE));
    }
    CHECK(out.n == 3 && !memcmp(out.data, "abc", 3));
    http1_init_request(&parser, NULL, NULL, NULL);
    parser.target_line = storage;
    parser.target_cap = 32;
    size_t used;
    CHECK(http1_feed(&parser, (const uint8_t *)wire, size, &used) == HTTP1_ERROR);
}

static void test_long_headers(void)
{
    char wire[8192], storage[8192];
    size_t n = fmt(wire, sizeof wire,
                   "HTTP/1.1 200 OK\r\nX-Large: %06000d\r\nContent-Length: 0\r\n\r\n", 0);
    for (unsigned split = 1; split < 300; split += 37) {
        struct http1 p;
        http1_init(&p, NULL, NULL, NULL);
        p.line_buffer = storage;
        p.line_cap = sizeof storage;
        size_t at = 0;
        while (at < n) {
            size_t used, take = n - at < split ? n - at : split;
            int result = http1_feed(&p, (const uint8_t *)wire + at, take, &used);
            CHECK(used == take && result == (at + used == n ? HTTP1_DONE : HTTP1_MORE));
            at += used;
        }
    }
    struct http1 p;
    http1_init(&p, NULL, NULL, NULL);
    p.line_buffer = storage;
    p.line_cap = 4096;
    size_t used;
    CHECK(http1_feed(&p, (const uint8_t *)wire, n, &used) == HTTP1_ERROR);
}
static int cut_header(void *ctx, const char *name, const char *value)
{
    size_t *seen = ctx;
    if (!strcmp(name, "x-long"))
        seen[0] = strlen(value);
    else if (!strcmp(name, "x-after"))
        seen[1] = 1;
    return 0;
}

/* With headers_max, a long header is cut rather than failing the request, unless it
 * frames the body, and the header block may reach headers_max bytes. */
static void test_cut_headers(void)
{
    static char wire[70000];
    size_t n =
        fmt(wire, sizeof wire, "GET / HTTP/1.1\r\nX-Long: %066000d\r\nX-After: 1\r\n\r\n", 0);
    size_t seen[2] = {0}, used;
    struct http1 p;
    http1_init_request(&p, cut_header, NULL, seen);
    p.headers_max = 1 << 20;
    CHECK(http1_feed(&p, (const uint8_t *)wire, n, &used) == HTTP1_DONE && used == n);
    CHECK(seen[0] == HTTP1_LINE_MAX - 1 - strlen("X-Long: ") && seen[1]);
    http1_init_request(&p, NULL, NULL, NULL);
    CHECK(http1_feed(&p, (const uint8_t *)wire, n, &used) == HTTP1_ERROR);
    n = fmt(wire, sizeof wire, "POST / HTTP/1.1\r\nContent-Length: %02000d\r\n\r\n", 5);
    http1_init_request(&p, NULL, NULL, NULL);
    p.headers_max = 1 << 20;
    CHECK(http1_feed(&p, (const uint8_t *)wire, n, &used) == HTTP1_ERROR);
}

int main(void)
{
    test_cut_headers();
    test_long_headers();
    test_long_target();
    test_head_response();
    test_http();
    test_request();
    test_request_write();
    test_stream_write();
    fd_printf(1, "size struct http1: %zu bytes\n", sizeof(struct http1));
    return 0;
}
