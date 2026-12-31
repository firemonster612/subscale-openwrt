/* Control upgrade and /key response checks. */
#include "../support/check.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "proto/ctrlconn.h"
#include "proto/json.h"
#include <string.h>

/* Upstream controlbase transcript, shared with unit_ts2021.c. */
static const char *response_hex =
    "020030244fe3b963e899dd295baffce248d3530f3a9a7479ba063002680ebfe7adad496"
    "1c3c82d23f4fcbfb7516a8a440582f8";
static const char *server_hex = "040016164bded82634536751e054e840d66a2c359e62dc7b91";

struct sink {
    uint8_t data[9000];
    size_t n;
    unsigned calls;
    int error;
};
static int collect(void *ctx, const uint8_t *p, size_t n)
{
    struct sink *s = ctx;
    CHECK(s->n + n <= sizeof s->data);
    memcpy(s->data + s->n, p, n);
    s->n += n;
    s->calls++;
    return s->error;
}
static size_t unhex(uint8_t *out, const char *s)
{
    size_t n = strlen(s) / 2;
    CHECK(hex_decode(out, s, 2 * n) == 0);
    return n;
}
static void test_upgrade(void)
{
    static struct ctrlconn c;
    struct machine_private machine, eph;
    struct machine_public server;
    uint8_t wire[256];
    for (unsigned i = 0; i < 32; i++) {
        machine.b[i] = i + 1;
        server.b[i] = i + 33;
        eph.b[i] = i + 65;
    }
    crypto_x25519_base(server.b, server.b);
    const struct ctrlconn_keys keys = {.machine = &machine, .ephemeral = &eph, .server = &server};
    const char *header = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: "
                         "tailscale-control-protocol\r\nConnection: upgrade\r\n\r\n";
    size_t n = strlen(header);
    memcpy(wire, header, n);
    n += unhex(wire + n, response_hex);
    n += unhex(wire + n, server_hex);
    for (unsigned split = 0; split < 2; split++) {
        struct sink out = {0};
        CHECK(ctrlconn_start(&c, "host", &keys, 148, collect, &out) == 0);
        out.n = 0;
        for (size_t pos = 0; pos < n;) {
            size_t take = split ? 1 : n - pos;
            CHECK(ctrlconn_feed(&c, wire + pos, take, collect, &out) == 0);
            pos += take;
        }
        CHECK(c.transport.ready && out.n == 6 && !memcmp(out.data, "server", 6));
    }
    struct sink out = {0};
    CHECK(ctrlconn_start(&c, "host", &keys, 148, collect, &out) == 0);
    const char *bad = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: wrong\r\n\r\n";
    CHECK(ctrlconn_feed(&c, (const uint8_t *)bad, strlen(bad), collect, &out) == -1);
    out.n = 0;
    CHECK(ctrlconn_start(&c, "host", &keys, 148, collect, &out) == 0);
    bad = "HTTP/1.1 100 Continue\r\nUpgrade: tailscale-control-protocol\r\n\r\n"
          "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n\r\n";
    CHECK(ctrlconn_feed(&c, (const uint8_t *)bad, strlen(bad), collect, &out) == -1);
}
static void test_key(void)
{
    struct ctrlconn_key k;
    uint8_t pub[32];
    memset(pub, 7, 32);
    char encoded[65], body[180];
    hex_encode(encoded, pub, 32);
    size_t n = fmt(body, sizeof body,
                   "{\"ignored\":{\"publicKey\":\"wrong\"},\"publicKey\":\"mkey:%s\"}", encoded);
    ctrlconn_key_init(&k);
    for (size_t i = 0; i < n; i++)
        CHECK(ctrlconn_key_feed(&k, (const uint8_t *)body + i, 1) >= 0);
    CHECK(ctrlconn_key_feed(&k, 0, 0) == JSON_DONE && !memcmp(k.key.b, pub, 32));
    const char *bad[] = {"{}", "[]", "null", "{\"publicKey\":7}",
                         "{\"nested\":{\"publicKey\":\"x\"}}"};
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        ctrlconn_key_init(&k);
        CHECK(ctrlconn_key_feed(&k, (const uint8_t *)bad[i], strlen(bad[i])) < 0);
    }
}
static void key_headers(void *ctx, uint32_t sid, int status, const struct h2_field *field)
{
    (void)ctx;
    (void)sid;
    (void)status;
    (void)field;
    CHECK(0);
}
static void key_data(void *ctx, uint32_t sid, const uint8_t *p, size_t n)
{
    (void)ctx;
    (void)sid;
    (void)p;
    (void)n;
    CHECK(0);
}
static void key_end(void *ctx, uint32_t sid, int err)
{
    (void)ctx;
    (void)sid;
    (void)err;
    CHECK(0);
}
static void test_https_key_request(void)
{
    static const uint8_t expected[] = "\0\0\x3f\x01\x05\0\0\0\x01"
                                      "\0\x07:method\x03GET\0\x07:scheme\x05https"
                                      "\0\x05:path\x0a/key?v=148\0\x0a:authority\x04host";
    static uint8_t buf[H2_BUFFER_SIZE];
    const struct h2_cb cb = {
        .write = collect, .headers = key_headers, .data = key_data, .end = key_end};
    struct h2_conn h;
    struct sink out = {0};
    CHECK(!h2_init(&h, &cb, &out, buf, sizeof buf));
    out.n = 0;
    char large[512];
    memset(large, 'x', sizeof large - 1);
    large[sizeof large - 1] = 0;
    CHECK(ctrlconn_key_h2_request(&h, large, 148) == -1 && out.n == 0);
    CHECK(!ctrlconn_key_h2_request(&h, "host", 148));
    CHECK(out.n == sizeof expected - 1 && !memcmp(out.data, expected, out.n));
    CHECK(!h2_init(&h, &cb, &out, buf, sizeof buf));
    out.n = 0;
    out.error = -4;
    CHECK(ctrlconn_key_h2_request(&h, "host", 148) == -4);
    CHECK(out.n == sizeof expected - 1 && !memcmp(out.data, expected, out.n));
}
int main(void)
{
    test_upgrade();
    test_key();
    test_https_key_request();
    fd_printf(1, "size struct ctrlconn_key: %zu bytes\n", sizeof(struct ctrlconn_key));
    return 0;
}
