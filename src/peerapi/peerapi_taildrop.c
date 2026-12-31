/* PeerAPI uploads and sender-scoped partial-file discovery and block hashes.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/loop.h"
#include "base/parse.h"
#include "base/url.h"
#include "crypto/crypto.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "peerapi/peerapi_internal.h"
#include "proto/json_write.h"
#include "taildrop/taildrop.h"
#include "taildrop/taildrop_http.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

static void put_error(struct peerapi_conn *c, enum taildrop_result result)
{
    const char *text = "Taildrop file operation failed";
    if (result == TAILDROP_INVALID_NAME)
        text = "invalid filename";
    else if (result == TAILDROP_NO_STORAGE)
        text = TAILDROP_NO_STORAGE_TEXT;
    else if (result == TAILDROP_CONFLICT)
        text = "file already exists";
    else if (result == TAILDROP_BUSY)
        text = "too many incoming transfers";
    peerapi_error(c, taildrop_http_status(result), text);
}
static const struct nm_node *authorize(struct peerapi_conn *c)
{
    const struct nm_node *peer = peerapi_peer(&c->remote);
    if (!taildrop_can_receive(peerapi_current_map(), peer, &c->remote)) {
        put_error(c, TAILDROP_NO_STORAGE);
        return NULL;
    }
    return peer;
}
void peerapi_put_header(struct peerapi_conn *c, const char *name, const char *value)
{
    if (strcmp(name, "range") != 0)
        return;
    size_t n = strlen(value);
    uint64_t offset;
    c->put.offset = n > 7 && !strncmp(value, LIT("bytes=")) && value[n - 1] == '-' &&
            !parse_u64(value + 6, n - 7, 10, &offset) && offset <= INT64_MAX
        ? (int64_t)offset
        : -1;
}

/* Whether the upload has kept PEERAPI_PUT_WINDOW_BYTES a window, counting n more bytes. Each
 * piece lands within PEERAPI_IDLE_MS of the last, so checking as pieces land suffices. */
static int fast_enough(struct peerapi_put_state *put, size_t n)
{
    uint64_t now = loop_now();
    put->window_bytes += n;
    if (now < put->window_end)
        return 1;
    int kept = put->window_bytes >= PEERAPI_PUT_WINDOW_BYTES;
    put->window_end = now + PEERAPI_PUT_WINDOW_MS;
    put->window_bytes = 0;
    return kept;
}
static void put_body(struct peerapi_conn *c, const uint8_t *p, size_t n)
{
    enum taildrop_result rc = taildrop_write(c->put.upload, p, n);
    if (rc)
        peerapi_error(c, taildrop_http_status(rc), "write: no space left on device");
    else if (!fast_enough(&c->put, n))
        peerapi_error(c, 408, "upload too slow");
    else if (n)
        loop_timer_set(&c->timer, PEERAPI_IDLE_MS);
}
static void start_upload(struct peerapi_conn *c, const struct nm_node *peer)
{
    if (c->put.offset < 0) {
        peerapi_error(c, 400, "invalid Range header");
        return;
    }
    char name[256];
    enum taildrop_result rc = url_unescape(name, sizeof name, c->path + PEERAPI_PUT_PREFIX_LEN)
        ? TAILDROP_INVALID_NAME
        : TAILDROP_OK;
    if (!rc)
        rc = taildrop_begin(&c->put.upload, netmap_string(peerapi_current_map(), peer->stable_id),
                            name, c->put.offset,
                            c->parser.chunked ? -1 : (int64_t)c->parser.remaining);
    if (rc) {
        put_error(c, rc);
        return;
    }
    c->read_body = put_body;
    c->put.window_end = loop_now() + PEERAPI_PUT_WINDOW_MS;
    c->put.window_bytes = 0;
}
int peerapi_route_headers_done(void *ctx)
{
    struct peerapi_conn *c = ctx;
    if (!peerapi_is_put(c) || strcmp(c->method, "PUT") != 0 || !peerapi_check_request(c))
        return 0;
    metric_inc(PEERAPI_PUT);
    const struct nm_node *peer = authorize(c);
    if (peer)
        start_upload(c, peer);
    if (c->put.upload)
        loop_timer_set(&c->timer, PEERAPI_IDLE_MS);
    return 0;
}
void peerapi_put_close(struct peerapi_conn *c)
{
    taildrop_abort(c->put.upload);
    c->put.upload = NULL;
    c->read_body = NULL;
    if (c->put.file_stream == PEERAPI_STREAM_HASHES && c->put.file_fd >= 0)
        close(c->put.file_fd);
    if (c->put.file_stream == PEERAPI_STREAM_LIST_FIRST ||
        c->put.file_stream == PEERAPI_STREAM_LIST_NEXT)
        taildrop_partials_close(&c->partials);
}
static size_t list_next(struct peerapi_conn *c)
{
    if (c->put.file_stream == PEERAPI_STREAM_LIST_END)
        return 0;
    const char *name;
    enum taildrop_listed listed = taildrop_partials_next(&c->partials, &name);
    if (listed == TAILDROP_LIST_PENDING)
        return PEERAPI_REPLY_PAUSE;
    if (listed != TAILDROP_LIST_ENTRY) {
        size_t n = fmt((char *)c->buf, sizeof c->buf,
                       c->put.file_stream == PEERAPI_STREAM_LIST_FIRST ? "null\n" : "]\n");
        c->put.file_stream = PEERAPI_STREAM_LIST_END;
        return n;
    }
    c->buf[0] = c->put.file_stream == PEERAPI_STREAM_LIST_FIRST ? '[' : ',';
    struct json_w w;
    json_w_init(&w, (char *)c->buf + 1, sizeof c->buf - 1);
    json_str(&w, name, strlen(name));
    c->put.file_stream = PEERAPI_STREAM_LIST_NEXT;
    return w.len + 1;
}
static size_t hashes_next(struct peerapi_conn *c)
{
    if (c->put.file_fd < 0)
        return 0;
    crypto_sha256_ctx hash;
    crypto_sha256_init(&hash);
    size_t count = 0;
    while (count < TAILDROP_HASH_BLOCK) {
        size_t cap = TAILDROP_HASH_BLOCK - count;
        if (cap > sizeof c->buf)
            cap = sizeof c->buf;
        ssize_t n = read(c->put.file_fd, c->buf, cap);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return 0;
        if (!n)
            break;
        crypto_sha256_update(&hash, c->buf, (size_t)n);
        count += (size_t)n;
    }
    uint8_t sum[32];
    crypto_sha256_final(&hash, sum);
    if (!count)
        return 0;
    char hex[65];
    hex_encode(hex, sum, sizeof sum);
    struct json_w w;
    json_w_init(&w, (char *)c->buf, sizeof c->buf - 1);
    json_obj(&w);
    json_key_str(&w, "checksum", hex);
    json_key_str(&w, "algo", "sha256");
    json_key_u64(&w, "size", count);
    json_obj_end(&w);
    c->buf[w.len++] = '\n';
    return w.len;
}
static void finish_upload(struct loop_timer *timer)
{
    peerapi_put(container_of(timer, struct peerapi_conn, timer));
}
void peerapi_put(struct peerapi_conn *c)
{
    if (c->length)
        return;
    const struct nm_node *peer = authorize(c);
    if (!peer)
        return;
    if (!strcmp(c->method, "PUT")) {
        if (!c->put.upload)
            start_upload(c, peer);
        if (!c->put.upload)
            return;
        enum taildrop_result rc = taildrop_finish(c->put.upload);
        if (rc == TAILDROP_PENDING) {
            c->timer.cb = finish_upload;
            loop_timer_set(&c->timer, 1);
            return;
        }
        c->put.upload = NULL;
        c->read_body = NULL;
        if (rc)
            put_error(c, rc);
        else
            peerapi_reply(c, taildrop_http_status(rc), "text/plain; charset=utf-8", "{}\n", 3);
        return;
    }
    if (strcmp(c->method, "GET") != 0) {
        peerapi_error(c, 405, "expected method GET or PUT");
        return;
    }
    if (!c->path[PEERAPI_PUT_PREFIX_LEN]) {
        _Static_assert(sizeof c->partials <= sizeof c->query, "a listing replaces the query");
        taildrop_partials_open(&c->partials, netmap_string(peerapi_current_map(), peer->stable_id));
        c->put.file_stream = PEERAPI_STREAM_LIST_FIRST;
        c->reply_next = list_next;
        peerapi_reply(c, 200, "text/plain; charset=utf-8", "", 0);
        return;
    }
    char name[256];
    if (url_unescape(name, sizeof name, c->path + PEERAPI_PUT_PREFIX_LEN) || taildrop_name(name)) {
        put_error(c, TAILDROP_INVALID_NAME);
        return;
    }
    enum taildrop_result rc = taildrop_partial(
        netmap_string(peerapi_current_map(), peer->stable_id), name, &c->put.file_fd);
    if (rc && rc != TAILDROP_NOT_FOUND) {
        put_error(c, rc);
        return;
    }
    c->put.file_stream = PEERAPI_STREAM_HASHES;
    c->reply_next = hashes_next;
    peerapi_reply(c, 200, "text/plain; charset=utf-8", "", 0);
}
