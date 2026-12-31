/* HTTP upgrade glue for Tailscale's Noise control connection, no network I/O.
 * Upgrade flow ported from control/controlhttp.
 * Copyright (c) Tailscale Inc & contributors
 * SPDX-License-Identifier: BSD-3-Clause */
#include "proto/ctrlconn.h"
#include "base/base64.h"
#include "base/byte_sink.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/lit.h"
#include "crypto/crypto.h"
#include "proto/h2.h"
#include "proto/http1.h"
#include "proto/json.h"
#include "proto/ts2021.h"
#include <stdint.h>
#include <string.h>

static int key_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct ctrlconn_key *k = ctx;
    if (t == JSON_OBJ && k->json.depth == 1)
        k->object = 1;
    if (!k->object)
        return -1;
    if (t == JSON_KEY && k->json.depth == 1) {
        k->expect = !truncated && n == 9 && !memcmp(s, LIT("publicKey"));
        return 0;
    }
    if (!k->expect)
        return 0;
    k->expect = 0;
    if (t != JSON_STR || truncated || n != 69 || memcmp(s, LIT("mkey:")) != 0 ||
        hex_decode(k->key.b, s + 5, 64))
        return -1;
    uint8_t zero[32] = {0};
    if (crypto_equal(k->key.b, zero, 32))
        return -1;
    k->found = 1;
    return 0;
}
void ctrlconn_key_init(struct ctrlconn_key *k)
{
    memset(k, 0, sizeof *k);
    json_init(&k->json, k->scratch, sizeof k->scratch, key_token, k);
}
int ctrlconn_key_feed(struct ctrlconn_key *k, const uint8_t *p, size_t n)
{
    if (n > 65536 - k->bytes) {
        k->json.error = JSON_INVALID;
        return JSON_INVALID;
    }
    k->bytes += n;
    int ret = json_feed(&k->json, p, n);
    if (ret == JSON_DONE && !k->found) {
        k->json.error = JSON_INVALID;
        return JSON_INVALID;
    }
    return ret;
}
static void key_path(char path[sizeof "/key?v=-9223372036854775808"], int64_t version)
{
    fmt(path, sizeof "/key?v=-9223372036854775808", "/key?v=%lld", (long long)version);
}
int ctrlconn_key_request(const char *host, int64_t version, byte_sink_fn *write, void *ctx)
{
    char path[sizeof "/key?v=-9223372036854775808"];
    key_path(path, version);
    const struct http1_request r = {.method = "GET", .target = path, .host = host};
    return http1_request(&r, NULL, write, ctx);
}
int ctrlconn_key_h2_request(struct h2_conn *h, const char *host, int64_t version)
{
    char path[sizeof "/key?v=-9223372036854775808"];
    key_path(path, version);
    const char *const hdrs[] = {":scheme", "https", NULL};
    const struct h2_request r = {.method = "GET", .path = path, .authority = host, .headers = hdrs};
    return h2_request_first(h, &r, 512);
}
static int upgrade_header(void *ctx, const char *name, const char *value)
{
    struct ctrlconn *c = ctx;
    if (c->http.status != 101)
        return 0;
    if (!strcmp(name, "upgrade"))
        c->protocol = !strcmp(value, "tailscale-control-protocol");
    if (!strcmp(name, "connection"))
        c->connection |= http1_header_token(value, "upgrade");
    return 0;
}
int ctrlconn_start(struct ctrlconn *c, const char *host, const struct ctrlconn_keys *keys,
                   uint16_t version, byte_sink_fn *write, void *ctx)
{
    uint8_t init[TS2021_INIT_SIZE];
    char b64[(TS2021_INIT_SIZE + 2) / 3 * 4 + 1];
    c->upgraded = c->protocol = c->connection = c->failed = 0;
    if (ts2021_init(&c->transport, keys->machine, keys->server, keys->ephemeral, version, init))
        goto fail;
    base64_encode(b64, init, sizeof init);
    const struct http1_header headers[] = {{"Upgrade", "tailscale-control-protocol"},
                                           {"Connection", "upgrade"},
                                           {"X-Tailscale-Handshake", b64}};
    http1_init(&c->http, upgrade_header, 0, c);
    const struct http1_request r = {
        .method = "POST", .target = "/ts2021", .host = host, .headers = headers, .count = 3};
    if (!http1_request(&r, NULL, write, ctx))
        return 0;
fail:
    c->failed = 1;
    ts2021_close(&c->transport);
    return -1;
}
int ctrlconn_feed(struct ctrlconn *c, const uint8_t *p, size_t n, byte_sink_fn *read, void *ctx)
{
    if (c->failed)
        return -1;
    if (!c->upgraded) {
        size_t used;
        int ret = http1_feed(&c->http, p, n, &used);
        if (ret == HTTP1_MORE)
            return 0;
        if (ret != HTTP1_UPGRADE || !c->protocol || !c->connection)
            goto fail;
        c->upgraded = 1;
        p += used;
        n -= used;
    }
    if (!ts2021_feed(&c->transport, p, n, read, ctx))
        return 0;
fail:
    c->failed = 1;
    ts2021_close(&c->transport);
    return -1;
}
