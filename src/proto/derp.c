/* DERP client protocol, ported from tailscale.com/derp.
 * Copyright (c) Tailscale Inc & contributors
 * SPDX-License-Identifier: BSD-3-Clause */
#include "proto/derp.h"
#include "base/bytes.h"
#include "base/key.h"
#include "base/random.h"
#include "crypto/crypto.h"
#include "proto/json.h"
#include <stdint.h>
#include <string.h>

static int fail(struct derp *d, enum derp_error error)
{
    crypto_box_stream_destroy(&d->info);
    d->error = error;
    return error;
}
static int write_bytes(struct derp *d, const uint8_t *p, size_t n)
{
    return n && d->cb.write(d->ctx, p, n) ? fail(d, DERP_IO) : 0;
}
static int header(struct derp *d, unsigned type, size_t n)
{
    uint8_t h[DERP_FRAME_HEADER];
    h[0] = (uint8_t)type;
    put_be32(h + 1, (uint32_t)n);
    return write_bytes(d, h, sizeof h);
}
static int frame(struct derp *d, unsigned type, const uint8_t *p, size_t n)
{
    if (d->error)
        return d->error;
    if (d->state == DERP_AWAIT_KEY)
        return DERP_PROTOCOL;
    return header(d, type, n) || write_bytes(d, p, n) ? d->error : 0;
}
void derp_init(struct derp *d, const struct node_private *private_key, const struct derp_cb *cb,
               void *ctx, uint8_t *buffer, size_t capacity)
{
    crypto_box_stream_destroy(&d->info);
    memset(d, 0, sizeof *d);
    d->cb = *cb;
    d->ctx = ctx;
    d->buffer = buffer;
    d->capacity = capacity;
    memcpy(d->private_key.b, private_key->b, 32);
    crypto_x25519_base(d->public_key.b, private_key->b);
}
static int client_info(struct derp *d)
{
    static const uint8_t magic[DERP_MAGIC_SIZE] = {'D', 'E', 'R', 'P', 0xf0, 0x9f, 0x94, 0x91};
    if (d->header[0] != DERP_SERVER_KEY || d->length < DERP_SERVER_KEY_SIZE ||
        memcmp(d->buffer, magic, sizeof magic) != 0)
        return fail(d, DERP_PROTOCOL);
    return derp_start(d, KEY_AT(struct node_public, d->buffer + DERP_MAGIC_SIZE));
}
int derp_start(struct derp *d, const struct node_public *server_key)
{
    if (d->error)
        return d->error;
    static const uint8_t ack[] = "{\"version\":2,\"CanAckPings\":true}",
                         no_ack[] = "{\"version\":2,\"CanAckPings\":false}";
    const uint8_t *info = d->greeting_only ? no_ack : ack;
    const size_t info_len = d->greeting_only ? sizeof no_ack - 1 : sizeof ack - 1;
    uint8_t out[DERP_KEY_SIZE + DERP_BOX_OVERHEAD + sizeof no_ack - 1];
    const size_t out_len = DERP_KEY_SIZE + DERP_BOX_OVERHEAD + info_len;
    uint8_t *nonce = out + DERP_KEY_SIZE, *sealed = nonce + DERP_NONCE_SIZE;
    d->server_key = *server_key;
    int rc = crypto_box_beforenm(d->shared_key, d->server_key.b, d->private_key.b);
    crypto_wipe(d->private_key.b, sizeof d->private_key.b);
    if (rc)
        return fail(d, DERP_AUTH);
    memcpy(out, d->public_key.b, DERP_KEY_SIZE);
    random_bytes(nonce, DERP_NONCE_SIZE);
    crypto_box_seal_afternm(sealed, info, info_len, nonce, d->shared_key);
    if (header(d, DERP_CLIENT_INFO, out_len) || write_bytes(d, out, out_len))
        return d->error;
    d->state = DERP_INFO_SENT;
    return 0;
}
/* Go's runDerpReader answers a ping best effort: a pong the writer cannot take yet is
 * dropped, not the connection. One write, so the frame is taken whole or not at all. */
static int pong(struct derp *d, const uint8_t data[DERP_PING_SIZE])
{
    uint8_t f[DERP_PONG_FRAME] = {DERP_PONG, 0, 0, 0, DERP_PING_SIZE};
    memcpy(f + DERP_FRAME_HEADER, data, DERP_PING_SIZE);
    int rc = d->cb.write(d->ctx, f, sizeof f);
    return rc && rc != 1 ? fail(d, DERP_IO) : 0;
}
static int known(unsigned type)
{
    return type == DERP_SERVER_INFO || type == DERP_RECV_PACKET || type == DERP_PEER_GONE ||
        type == DERP_PEER_PRESENT || type == DERP_PING || type == DERP_PONG ||
        type == DERP_HEALTH || type == DERP_RESTARTING;
}
struct info_parser {
    struct derp *d;
    unsigned depth, field, object;
};
/* The box API authenticates contiguous messages; an oversized ServerInfo is
 * authenticated as it streams past and only its kept prefix is decrypted. */
static int info_open_prefix(struct derp *d, size_t n)
{
    uint8_t *tag = d->buffer + DERP_NONCE_SIZE;
    int rc = crypto_box_stream_final(&d->info, tag);
    if (!rc)
        crypto_box_stream_prefix(tag, d->buffer + DERP_BOX_OVERHEAD, n, d->buffer, d->shared_key);
    return rc;
}
static int info_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct info_parser *p = ctx;
    if (t == JSON_OBJ || t == JSON_ARR) {
        if (!p->depth)
            p->object = t == JSON_OBJ;
        p->depth++;
        p->field = 0;
        return 0;
    }
    if (t == JSON_OBJ_END || t == JSON_ARR_END) {
        p->depth--;
        return 0;
    }
    if (t == JSON_KEY) {
        p->field = 0;
        if (p->depth == 1 && !truncated) {
            if (n == sizeof "TokenBucketBytesPerSecond" - 1 &&
                !memcmp(s, "TokenBucketBytesPerSecond", n))
                p->field = 1;
            if (n == sizeof "TokenBucketBytesBurst" - 1 && !memcmp(s, "TokenBucketBytesBurst", n))
                p->field = 2;
        }
        return 0;
    }
    if (p->field) {
        uint64_t value;
        if (t == JSON_NULL) {
            p->field = 0;
            return 0;
        }
        if (t != JSON_NUM || truncated || json_parse_u64(s, n, &value))
            return -1;
        if (p->field == 1)
            p->d->rate = value;
        else
            p->d->burst = value;
        p->field = 0;
    }
    return 0;
}
static void deliver(struct derp *d, unsigned type, const uint8_t *p, size_t n)
{
    if (!d->cb.message)
        return;
    struct derp_frame frame = {.type = type, .body = p, .len = n};
    switch (type) {
    case DERP_RECV_PACKET:
        frame.peer.packet = p + DERP_KEY_SIZE;
        frame.peer.packet_len = n - DERP_KEY_SIZE;
        frame.peer.key = KEY_AT(struct node_public, p);
        break;
    case DERP_PEER_GONE:
        frame.peer.reason = n > DERP_KEY_SIZE ? p[DERP_KEY_SIZE] : 0;
        frame.peer.key = KEY_AT(struct node_public, p);
        break;
    case DERP_PEER_PRESENT:
        frame.peer.key = KEY_AT(struct node_public, p);
        break;
    case DERP_RESTARTING:
        frame.restarting.reconnect_ms = be32(p);
        frame.restarting.try_ms = be32(p + 4);
        break;
    case DERP_PONG:
        frame.pong = n == DERP_PING_SIZE ? p : NULL;
        break;
    default:
        break;
    }
    d->cb.message(d->ctx, &frame);
}
static int message(struct derp *d)
{
    uint8_t *p = d->buffer;
    size_t n = d->length;
    int oversized = n > d->capacity;
    if (oversized)
        n = d->capacity;
    unsigned type = d->header[0];
    if (d->state == DERP_AWAIT_KEY)
        return client_info(d);
    if (type == DERP_SERVER_INFO) {
        uint8_t *box = p + DERP_NONCE_SIZE;
        if (n < DERP_BOX_OVERHEAD ||
            (oversized ? info_open_prefix(d, n - DERP_BOX_OVERHEAD)
                       : crypto_box_open_afternm(box, box, n - DERP_NONCE_SIZE, p, d->shared_key)))
            return fail(d, DERP_AUTH);
        p = box;
        n -= DERP_BOX_OVERHEAD;
        struct json_parser parser;
        struct info_parser info = {.d = d};
        char scratch[32];
        d->rate = d->burst = 0;
        json_init(&parser, scratch, sizeof scratch, info_token, &info);
        if (json_feed(&parser, p, n) < 0 ||
            (!oversized && json_feed(&parser, NULL, 0) != JSON_DONE) || !info.object ||
            d->burst > UINT64_MAX / 1000)
            return fail(d, DERP_PROTOCOL);
        d->state = DERP_READY;
    } else if (type == DERP_RECV_PACKET || type == DERP_PEER_GONE || type == DERP_PEER_PRESENT) {
        if (type == DERP_RECV_PACKET && oversized) {
            if (!d->cb.large)
                d->dropped_packets++;
            return 0;
        }
        if (n < DERP_KEY_SIZE)
            return 0;
    } else if (type == DERP_PING || type == DERP_PONG || type == DERP_RESTARTING) {
        if (n < DERP_PING_SIZE)
            return 0;
        if (type == DERP_PING && pong(d, p))
            return d->error;
    } else if (type == DERP_KEEP_ALIVE)
        n = 0;
    else if (type != DERP_HEALTH)
        return 0;
    deliver(d, type, p, n);
    return d->error;
}
int derp_feed(struct derp *d, const uint8_t *p, size_t n)
{
    if (d->error)
        return d->error;
    while (n && (!d->greeting_only || d->state == DERP_AWAIT_KEY)) {
        if (d->head_used < DERP_FRAME_HEADER) {
            size_t count = DERP_FRAME_HEADER - d->head_used;
            if (count > n)
                count = n;
            memcpy(d->header + d->head_used, p, count);
            d->head_used += count;
            p += count;
            n -= count;
            if (d->head_used != DERP_FRAME_HEADER)
                continue;
            d->length = be32(d->header + 1);
            d->used = 0;
            if (d->length >
                (d->state != DERP_AWAIT_KEY ? DERP_MAX_FRAME : DERP_MAX_SERVER_KEY_FRAME))
                return fail(d, DERP_SIZE);
            if (d->header[0] == DERP_RECV_PACKET && d->length > DERP_MAX_PACKET + DERP_KEY_SIZE)
                return fail(d, DERP_SIZE);
            if (d->capacity < DERP_MIN_CAPACITY)
                return fail(d, DERP_SIZE);
        }
        size_t count = d->length - d->used;
        if (count > n)
            count = n;
        if (d->header[0] == DERP_RECV_PACKET && d->length > d->capacity) {
            if (d->cb.large)
                d->cb.large(d->ctx, p, count, d->used, d->length);
        } else if (known(d->header[0]) || d->state == DERP_AWAIT_KEY) {
            size_t keep = d->used < d->capacity ? d->capacity - d->used : 0;
            if (keep > count)
                keep = count;
            if (keep)
                memcpy(d->buffer + d->used, p, keep);
            if (d->header[0] == DERP_SERVER_INFO && d->length > d->capacity) {
                if (d->used < DERP_BOX_OVERHEAD && d->used + count >= DERP_BOX_OVERHEAD)
                    crypto_box_stream_init(&d->info, d->buffer, d->shared_key);
                size_t skip = d->used < DERP_BOX_OVERHEAD ? DERP_BOX_OVERHEAD - d->used : 0;
                if (count > skip)
                    crypto_box_stream_update(&d->info, p + skip, count - skip);
            }
        }
        d->used += count;
        p += count;
        n -= count;
        if (d->used != d->length)
            continue;
        if (message(d))
            return d->error;
        d->head_used = 0;
    }
    return 0;
}
int derp_send(struct derp *d, const struct node_public *dst, const uint8_t *p, size_t n)
{
    if (d->error)
        return d->error;
    if (d->state == DERP_AWAIT_KEY)
        return DERP_PROTOCOL;
    if (n > DERP_MAX_PACKET)
        return DERP_SIZE;
    return header(d, DERP_SEND_PACKET, DERP_KEY_SIZE + n) ||
            write_bytes(d, dst->b, DERP_KEY_SIZE) || write_bytes(d, p, n)
        ? d->error
        : 0;
}
int derp_note_preferred(struct derp *d, int preferred)
{
    uint8_t b = !!preferred;
    return frame(d, DERP_NOTE_PREFERRED, &b, 1);
}
int derp_ping(struct derp *d, const uint8_t data[DERP_PING_SIZE])
{
    return frame(d, DERP_PING, data, DERP_PING_SIZE);
}
void derp_destroy(struct derp *d)
{
    crypto_wipe(d->private_key.b, sizeof d->private_key.b);
    crypto_wipe(d->shared_key, sizeof d->shared_key);
    crypto_box_stream_destroy(&d->info);
    d->error = DERP_PROTOCOL;
}

const struct node_public *derp_server_key(const struct derp *d)
{
    return &d->server_key;
}
