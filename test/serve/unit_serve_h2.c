/* Verify HTTP/2 stream isolation and connection errors over a fragmented wire. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "../support/listener.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "proto/h2.h"
#include "serve/serve.h"
#include "serve/serve_h2.h"
#include "serve/serve_http_internal.h"
#include "serve/serve_internal.h"
#include "serveconfig/serve_config.h"
#include <errno.h>
#include <nghttp2/nghttp2.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

struct fixture {
    struct serve_http_conn *front;
    int peer;
};
static struct fixture start(void)
{
    int fds[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fds));
    struct netaddr peer;
    CHECK(!netaddr_parse(&peer, "100.64.0.1"));
    struct serve_http_conn *front = serve_http_open(443, "", &peer, 0);
    CHECK(front);
    CHECK(!conn_adopt(serve_stream_side(&front->stream, SERVE_CLIENT), fds[0]));
    CHECK(!serve_h2_open(front));
    serve_http_enter(front, SERVE_HTTP_H2);
    return (struct fixture){front, fds[1]};
}

static void send_fragments(struct fixture *f, const void *data, size_t n)
{
    const uint8_t *bytes = data;
    for (size_t i = 0; i < n;) {
        size_t take = 1 + i % 17;
        if (take > n - i)
            take = n - i;
        CHECK(write(f->peer, bytes + i, take) == (ssize_t)take);
        i += take;
        serve_http_drive(f->front, CONN_WAKE);
    }
}

static void send_frame(struct fixture *f, uint8_t type, uint8_t flags, uint8_t id,
                       const uint8_t *payload, size_t n)
{
    uint8_t h[H2_FRAME_HEADER_SIZE] = {0, (uint8_t)(n >> 8), (uint8_t)n, type, flags, 0, 0, 0, id};
    send_fragments(f, h, sizeof h);
    send_fragments(f, payload, n);
}

/* A GET / with HTTPS and authority example, using RFC 7541's static table. */
static const uint8_t get[] = {0x82, 0x84, 0x87, 0x01, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e'};
/* GET / and POST /api/x to node1.tail.test, which the proxy configuration routes. */
#define NODE1 0x01, 15, 'n', 'o', 'd', 'e', '1', '.', 't', 'a', 'i', 'l', '.', 't', 'e', 's', 't'
static const uint8_t get_node1[] = {0x82, 0x84, 0x87, NODE1};
static const uint8_t post_api[] = {0x83, 0x87, 0x04, 6, '/', 'a', 'p', 'i', '/', 'x', NODE1};

static void start_session(struct fixture *f)
{
    send_fragments(f, LIT("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
    send_frame(f, NGHTTP2_SETTINGS, 0, 0, NULL, 0);
}

static unsigned response_error(struct fixture *f, uint8_t type, uint32_t stream)
{
    uint8_t buf[1024];
    serve_http_drive(f->front, CONN_WAKE);
    ssize_t n = read(f->peer, buf, sizeof buf);
    CHECK(n > 0);
    unsigned result = UINT32_MAX;
    for (size_t i = 0; i < (size_t)n;) {
        const uint8_t *h = buf + i;
        CHECK((size_t)n - i >= H2_FRAME_HEADER_SIZE);
        size_t len = (size_t)h[0] << 16 | (size_t)h[1] << 8 | h[2];
        i += H2_FRAME_HEADER_SIZE + len;
        CHECK(i <= (size_t)n);
        if (h[3] == type && be32(h + 5) == stream) {
            if (type == NGHTTP2_RST_STREAM || type == NGHTTP2_GOAWAY) {
                CHECK(len >= (type == NGHTTP2_RST_STREAM ? 4u : 8u));
                result = be32(h + H2_FRAME_HEADER_SIZE + (type == NGHTTP2_GOAWAY ? 4 : 0));
            } else
                result = h[4];
        }
    }
    return result;
}

static void streams(struct fixture *f)
{
    start_session(f);
    send_frame(f, NGHTTP2_SETTINGS, NGHTTP2_FLAG_ACK, 0, NULL, 0);

    send_frame(f, NGHTTP2_HEADERS, NGHTTP2_FLAG_END_STREAM, 1, get, 3);
    send_frame(f, NGHTTP2_CONTINUATION, NGHTTP2_FLAG_END_HEADERS, 1, get + 3, sizeof get - 3);
    CHECK(response_error(f, NGHTTP2_DATA, 1) == NGHTTP2_FLAG_END_STREAM);

    uint8_t large[sizeof get + 256];
    memcpy(large, get, sizeof get);
    memset(large + sizeof get, 0xba, sizeof large - sizeof get); /* user-agent, empty */
    uint8_t flags = NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM;
    send_frame(f, NGHTTP2_HEADERS, flags, 3, large, sizeof large);
    CHECK(response_error(f, NGHTTP2_RST_STREAM, 3) == NGHTTP2_ENHANCE_YOUR_CALM);

    struct serve_http_conn *held[SERVE_CONNS - 1];
    for (unsigned i = 0; i < SERVE_CONNS - 1; i++) {
        held[i] = serve_http_open(443, "", &(struct netaddr){0}, 0);
        CHECK(held[i]);
    }
    send_frame(f, NGHTTP2_HEADERS, flags, 5, get, sizeof get);
    CHECK(response_error(f, NGHTTP2_RST_STREAM, 5) == NGHTTP2_REFUSED_STREAM);
    for (unsigned i = 0; i < SERVE_CONNS - 1; i++)
        serve_http_close(held[i]);

    send_frame(f, NGHTTP2_HEADERS, flags, 7, get, sizeof get);
    CHECK(response_error(f, NGHTTP2_DATA, 7) == NGHTTP2_FLAG_END_STREAM);
}

static struct netmap map;
static uint8_t map_arena[8192];
static struct serve_config config;
/* /api/ proxies to a loopback listener whose connections Serve never sees complete, as no
 * loop runs: a proxied request waits in its dial and reads none of its body. */
static int proxy_to_listener(void)
{
    struct netaddr at = listener_loopback(AF_INET);
    int listener = listener_open(&at, SOCK_NONBLOCK);
    const char *node = "{\"Node\":{\"Name\":\"node1.tail.test.\"}}";
    netmap_fixture(&map, map_arena, sizeof map_arena, node, strlen(node));
    char json[256];
    fmt(json, sizeof json,
        "{\"Web\":{\"node1.tail.test:443\":{\"Handlers\":{"
        "\"/api/\":{\"Proxy\":\"http://127.0.0.1:%u\"},\"/\":{\"Text\":\"next\"}}}}}",
        at.port);
    CHECK(!serve_config_parse(&config, json, strlen(json)));
    serve_apply(&map, serve_config_view(&config));
    return listener;
}
static int dialed(int listener)
{
    int fd = accept4(listener, NULL, NULL, SOCK_NONBLOCK);
    CHECK(fd >= 0 || errno == EAGAIN);
    if (fd >= 0)
        close(fd);
    return fd >= 0;
}

/* A reset read in the same batch as its request's head cancels it before any dial, and a
 * stalled upload's early bytes leave the session free to finish a sibling request. */
static void early_streams(struct fixture *f, int listener)
{
    start_session(f);
    uint8_t batch[2 * H2_FRAME_HEADER_SIZE + sizeof post_api + 4] = {
        0, 0, sizeof post_api, NGHTTP2_HEADERS, NGHTTP2_FLAG_END_HEADERS, 0, 0, 0, 1};
    memcpy(batch + H2_FRAME_HEADER_SIZE, post_api, sizeof post_api);
    uint8_t *reset = batch + H2_FRAME_HEADER_SIZE + sizeof post_api;
    memcpy(reset, (uint8_t[]){0, 0, 4, NGHTTP2_RST_STREAM, 0, 0, 0, 0, 1, 0, 0, 0, 8}, 13);
    CHECK(write(f->peer, batch, sizeof batch) == sizeof batch);
    serve_http_drive(f->front, CONN_WAKE);
    CHECK(!dialed(listener));

    send_frame(f, NGHTTP2_HEADERS, NGHTTP2_FLAG_END_HEADERS, 3, post_api, sizeof post_api);
    CHECK(dialed(listener));
    uint8_t body[4000];
    memset(body, 'u', sizeof body);
    for (unsigned i = 0; i < 3; i++)
        send_frame(f, NGHTTP2_DATA, 0, 3, body, sizeof body);
    send_frame(f, NGHTTP2_SETTINGS, NGHTTP2_FLAG_ACK, 0, NULL, 0);
    uint8_t flags = NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM;
    send_frame(f, NGHTTP2_HEADERS, flags, 5, get_node1, sizeof get_node1);
    CHECK(response_error(f, NGHTTP2_DATA, 5) == NGHTTP2_FLAG_END_STREAM);

    /* nghttp2 itself never checks a CONTINUATION frame's length. */
    send_frame(f, NGHTTP2_HEADERS, 0, 7, get_node1, 3);
    const uint8_t oversized[H2_FRAME_HEADER_SIZE] = {0, 0x40, 1, NGHTTP2_CONTINUATION, 0, 0,
                                                     0, 0,    7};
    CHECK(write(f->peer, oversized, sizeof oversized) == sizeof oversized);
    CHECK(response_error(f, NGHTTP2_GOAWAY, 0) == NGHTTP2_FRAME_SIZE_ERROR);
}

/* A Huffman string longer than the header budget closes the session before nghttp2 sizes a
 * buffer for it: 65535 encoded bytes would take 102 KiB. */
static void long_string(struct fixture *f)
{
    start_session(f);
    /* No END_HEADERS: without the bound, nghttp2 would wait for the string's bytes. */
    const uint8_t frame[] = {
        0, 0, 8, NGHTTP2_HEADERS, 0, 0, 0, 0, 1, 0x82, 0x84, 0x87, 0x00, 0xff, 0x80, 0xff, 0x03};
    CHECK(write(f->peer, frame, sizeof frame) == sizeof frame);
    serve_http_drive(f->front, CONN_WAKE);
    uint8_t buf[1024];
    ssize_t n;
    while ((n = read(f->peer, buf, sizeof buf)) > 0)
        ;
    CHECK(n == 0);
}

int main(void)
{
    CHECK(!loop_init());
    conn_init(NULL);
    struct fixture f = start();
    streams(&f);
    const uint8_t bad_ping[H2_FRAME_HEADER_SIZE + 7] = {0, 0, 7, NGHTTP2_PING};
    CHECK(write(f.peer, bad_ping, sizeof bad_ping) == sizeof bad_ping);
    CHECK(response_error(&f, NGHTTP2_GOAWAY, 0) == NGHTTP2_FRAME_SIZE_ERROR);
    serve_http_close(f.front);
    close(f.peer);

    int listener = proxy_to_listener();
    struct fixture early = start();
    early_streams(&early, listener);
    serve_http_close(early.front);
    close(early.peer);
    struct fixture huge = start();
    long_string(&huge);
    close(huge.peer);
    serve_apply(NULL, (struct serve_view){0});
    close(listener);
    return 0;
}
