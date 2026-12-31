/* Discovery codecs, ported from Tailscale disco/disco.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "proto/disco.h"
#include "base/bytes.h"
#include "base/key.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "crypto/crypto.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
enum {
    SENDER_OFFSET = DISCO_MAGIC_SIZE,
    NONCE_OFFSET = SENDER_OFFSET + DISCO_KEY_SIZE,
    BOX_OFFSET = NONCE_OFFSET + DISCO_NONCE_SIZE,
    IPV4_MAPPED_OFFSET = DISCO_IP_SIZE - 4,
    IPV4_MARKER_OFFSET = IPV4_MAPPED_OFFSET - 2,
    PING_NODE_OFFSET = DISCO_TXID_SIZE,
    PING_BODY_SIZE = PING_NODE_OFFSET + DISCO_KEY_SIZE,
    PING_MIN_SIZE = DISCO_MSG_HEADER_SIZE + DISCO_TXID_SIZE,
    PONG_ENDPOINT_OFFSET = DISCO_TXID_SIZE,
    PONG_BODY_SIZE = PONG_ENDPOINT_OFFSET + DISCO_ENDPOINT_SIZE,
    BIND_GENERATION_OFFSET = sizeof(uint32_t),
    BIND_KEY_OFFSET = BIND_GENERATION_OFFSET + sizeof(uint32_t),
    BIND_CHALLENGE_OFFSET = BIND_KEY_OFFSET + DISCO_KEY_SIZE,
    BIND_BODY_SIZE = BIND_CHALLENGE_OFFSET + DISCO_RELAY_CHALLENGE_SIZE,
    ALLOC_REQUEST_GENERATION_OFFSET = DISCO_RELAY_KEYS_SIZE,
    ALLOC_REQUEST_SIZE = ALLOC_REQUEST_GENERATION_OFFSET + sizeof(uint32_t),
    ALLOC_RESPONSE_RELAY_OFFSET = sizeof(uint32_t),
    RELAY_CLIENT_KEYS_OFFSET = DISCO_KEY_SIZE,
    RELAY_LAMPORT_OFFSET = RELAY_CLIENT_KEYS_OFFSET + DISCO_RELAY_KEYS_SIZE,
    RELAY_VNI_OFFSET = RELAY_LAMPORT_OFFSET + sizeof(uint64_t),
    RELAY_BIND_LIFETIME_OFFSET = RELAY_VNI_OFFSET + sizeof(uint32_t),
    RELAY_STEADY_LIFETIME_OFFSET = RELAY_BIND_LIFETIME_OFFSET + sizeof(uint64_t),
    RELAY_MIN_SIZE = DISCO_RELAY_SIZE + DISCO_ENDPOINT_SIZE
};
_Static_assert(BOX_OFFSET == 62 && BOX_OFFSET + DISCO_TAG_SIZE == DISCO_HEADER_SIZE &&
                   DISCO_HEADER_SIZE == 78,
               "disco envelope wire size");
_Static_assert(DISCO_TAG_SIZE + DISCO_MSG_HEADER_SIZE == 18, "minimum sealed message wire size");
_Static_assert(PING_MIN_SIZE == 14 && PING_BODY_SIZE == 44 && DISCO_PING_SIZE == 124 &&
                   PONG_BODY_SIZE == 30,
               "Ping and Pong wire sizes");
_Static_assert(DISCO_ENDPOINT_SIZE == 18 && DISCO_RELAY_SIZE == 124 && RELAY_MIN_SIZE == 142 &&
                   RELAY_STEADY_LIFETIME_OFFSET + sizeof(uint64_t) == DISCO_RELAY_SIZE,
               "relay and endpoint wire sizes");
_Static_assert(BIND_BODY_SIZE == 72 && ALLOC_REQUEST_SIZE == 68 &&
                   DISCO_ALLOC_RESPONSE_SIZE == 128 && DISCO_MAX_SEALED == 1360,
               "relay bind and allocation wire sizes");

static const uint8_t magic[DISCO_MAGIC_SIZE] = {0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac};
static int nonzero(const uint8_t *p, size_t n)
{
    uint8_t v = 0;
    while (n--)
        v |= *p++;
    return v != 0;
}
static void read_endpoint(struct netaddr *a, const uint8_t *p)
{
    a->family = AF_INET6;
    memcpy(a->ip, p, DISCO_IP_SIZE);
    netaddr_unmap(a);
    a->port = be16(p + DISCO_IP_SIZE);
}
static int write_endpoint(uint8_t *p, const struct netaddr *a)
{
    if (a->family != AF_INET && a->family != AF_INET6)
        return -1;
    if (a->family == AF_INET) {
        memset(p, 0, IPV4_MARKER_OFFSET);
        p[IPV4_MARKER_OFFSET] = p[IPV4_MARKER_OFFSET + 1] = 0xff; /* ::ffff:a.b.c.d */
    }
    memcpy(p + (a->family == AF_INET ? IPV4_MAPPED_OFFSET : 0), a->ip, netaddr_ip_len(a->family));
    put_be16(p + DISCO_IP_SIZE, a->port);
    return 0;
}
_Static_assert(sizeof((struct disco_relay){0}).client_keys == DISCO_RELAY_KEYS_SIZE,
               "the client keys are their wire bytes");
static void read_relay(struct disco_relay *r, const uint8_t *p)
{
    memcpy(r->server_key.b, p, DISCO_KEY_SIZE);
    memcpy(r->client_keys, p + RELAY_CLIENT_KEYS_OFFSET, DISCO_RELAY_KEYS_SIZE);
    r->lamport_id = be64(p + RELAY_LAMPORT_OFFSET);
    r->vni = be32(p + RELAY_VNI_OFFSET);
    r->bind_lifetime = be64(p + RELAY_BIND_LIFETIME_OFFSET);
    r->steady_state_lifetime = be64(p + RELAY_STEADY_LIFETIME_OFFSET);
}
static void write_relay(uint8_t *p, const struct disco_relay *r)
{
    memcpy(p, r->server_key.b, DISCO_KEY_SIZE);
    memcpy(p + RELAY_CLIENT_KEYS_OFFSET, r->client_keys, DISCO_RELAY_KEYS_SIZE);
    put_be64(p + RELAY_LAMPORT_OFFSET, r->lamport_id);
    put_be32(p + RELAY_VNI_OFFSET, r->vni);
    put_be64(p + RELAY_BIND_LIFETIME_OFFSET, r->bind_lifetime);
    put_be64(p + RELAY_STEADY_LIFETIME_OFFSET, r->steady_state_lifetime);
}
int disco_parse(struct disco_msg *m, const uint8_t *p, size_t n)
{
    if (n < DISCO_MSG_HEADER_SIZE ||
        (n > DISCO_MAX_PACKET - DISCO_HEADER_SIZE &&
         p[DISCO_TYPE_OFFSET] < DISCO_BIND_UDP_RELAY_ENDPOINT))
        return -1;
    memset(m, 0, offsetof(struct disco_msg, endpoints));
    m->type = p[DISCO_TYPE_OFFSET];
    uint8_t ver = p[DISCO_VERSION_OFFSET];
    p += DISCO_MSG_HEADER_SIZE;
    n -= DISCO_MSG_HEADER_SIZE;
    size_t head = 0;
    switch (m->type) {
    case DISCO_PING:
        if (n < DISCO_TXID_SIZE)
            return -1;
        memcpy(m->txid, p, DISCO_TXID_SIZE);
        m->padding = n - DISCO_TXID_SIZE;
        if (n >= PING_BODY_SIZE && nonzero(p + PING_NODE_OFFSET, DISCO_KEY_SIZE)) {
            memcpy(m->node_key.b, p + PING_NODE_OFFSET, DISCO_KEY_SIZE);
            m->padding -= DISCO_KEY_SIZE;
        }
        return 0;
    case DISCO_PONG:
        if (n < PONG_BODY_SIZE)
            return -1;
        memcpy(m->txid, p, DISCO_TXID_SIZE);
        read_endpoint(&m->endpoints[0], p + PONG_ENDPOINT_OFFSET);
        m->nendpoints = 1;
        return 0;
    case DISCO_CALL_ME_MAYBE:
        if (ver || n % DISCO_ENDPOINT_SIZE)
            return 0;
        break;
    case DISCO_BIND_UDP_RELAY_ENDPOINT:
    case DISCO_BIND_UDP_RELAY_ENDPOINT_CHALLENGE:
    case DISCO_BIND_UDP_RELAY_ENDPOINT_ANSWER:
        if (n < BIND_BODY_SIZE)
            return -1;
        m->bind.vni = be32(p);
        m->bind.generation = be32(p + BIND_GENERATION_OFFSET);
        memcpy(m->bind.remote_key.b, p + BIND_KEY_OFFSET, DISCO_KEY_SIZE);
        memcpy(m->bind.challenge, p + BIND_CHALLENGE_OFFSET, DISCO_RELAY_CHALLENGE_SIZE);
        return 0;
    case DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST:
        if (ver)
            return 0;
        if (n < ALLOC_REQUEST_SIZE)
            return -1;
        memcpy(m->relay.client_keys, p, DISCO_RELAY_KEYS_SIZE);
        m->generation = be32(p + ALLOC_REQUEST_GENERATION_OFFSET);
        return 0;
    case DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE:
        if (ver)
            return 0;
        if (n < ALLOC_RESPONSE_RELAY_OFFSET)
            return -1;
        m->generation = be32(p);
        p += ALLOC_RESPONSE_RELAY_OFFSET;
        n -= ALLOC_RESPONSE_RELAY_OFFSET;
        /* fall through */
    case DISCO_CALL_ME_MAYBE_VIA:
        if (ver)
            return 0;
        if (n < RELAY_MIN_SIZE || (n - DISCO_RELAY_SIZE) % DISCO_ENDPOINT_SIZE)
            return -1;
        head = DISCO_RELAY_SIZE;
        if ((n - head) / DISCO_ENDPOINT_SIZE > DISCO_MAX_ENDPOINTS)
            return DISCO_ERR_LIMIT;
        read_relay(&m->relay, p);
        break;
    default:
        return -1;
    }
    p += head;
    n -= head;
    m->nendpoints = n / DISCO_ENDPOINT_SIZE;
    /* Preserve truncation for the original, direct CallMeMaybe. */
    if (m->nendpoints > DISCO_MAX_ENDPOINTS)
        m->nendpoints = DISCO_MAX_ENDPOINTS;
    for (size_t i = 0; i < m->nendpoints; i++)
        read_endpoint(&m->endpoints[i], p + i * DISCO_ENDPOINT_SIZE);
    return 0;
}
void disco_msg_reset(struct disco_msg *m, enum disco_type type)
{
    memset(m, 0, offsetof(struct disco_msg, endpoints));
    m->type = (uint8_t)type;
}
int disco_marshal(uint8_t *out, size_t cap, const struct disco_msg *m)
{
    size_t n, head = 0, eps = 0;
    if (m->nendpoints > DISCO_MAX_ENDPOINTS)
        return m->type == DISCO_CALL_ME_MAYBE_VIA ||
                m->type == DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE
            ? DISCO_ERR_LIMIT
            : -1;
    switch (m->type) {
    case DISCO_PING:
        if (m->padding > DISCO_MAX_PACKET - DISCO_HEADER_SIZE - PING_MIN_SIZE -
                (nonzero(m->node_key.b, DISCO_KEY_SIZE) ? DISCO_KEY_SIZE : 0u))
            return -1;
        n = DISCO_TXID_SIZE + (nonzero(m->node_key.b, DISCO_KEY_SIZE) ? DISCO_KEY_SIZE : 0) +
            m->padding;
        break;
    case DISCO_PONG:
        n = PONG_BODY_SIZE;
        break;
    case DISCO_CALL_ME_MAYBE:
        eps = m->nendpoints;
        n = eps * DISCO_ENDPOINT_SIZE;
        break;
    case DISCO_BIND_UDP_RELAY_ENDPOINT:
    case DISCO_BIND_UDP_RELAY_ENDPOINT_CHALLENGE:
    case DISCO_BIND_UDP_RELAY_ENDPOINT_ANSWER:
        n = BIND_BODY_SIZE;
        break;
    case DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST:
        n = ALLOC_REQUEST_SIZE;
        break;
    case DISCO_CALL_ME_MAYBE_VIA:
    case DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE:
        head = m->type == DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE ? DISCO_ALLOC_RESPONSE_SIZE
                                                                     : DISCO_RELAY_SIZE;
        eps = m->nendpoints;
        n = head + eps * DISCO_ENDPOINT_SIZE;
        break;
    default:
        return -1;
    }
    if (cap < n + DISCO_MSG_HEADER_SIZE)
        return -1;
    memset(out, 0, n + DISCO_MSG_HEADER_SIZE);
    out[DISCO_TYPE_OFFSET] = m->type;
    uint8_t *p = out + DISCO_MSG_HEADER_SIZE;
    switch (m->type) {
    case DISCO_PING:
        memcpy(p, m->txid, DISCO_TXID_SIZE);
        if (nonzero(m->node_key.b, DISCO_KEY_SIZE))
            memcpy(p + PING_NODE_OFFSET, m->node_key.b, DISCO_KEY_SIZE);
        break;
    case DISCO_PONG:
        memcpy(p, m->txid, DISCO_TXID_SIZE);
        if (write_endpoint(p + PONG_ENDPOINT_OFFSET, &m->endpoints[0]))
            return -1;
        break;
    case DISCO_BIND_UDP_RELAY_ENDPOINT:
    case DISCO_BIND_UDP_RELAY_ENDPOINT_CHALLENGE:
    case DISCO_BIND_UDP_RELAY_ENDPOINT_ANSWER:
        put_be32(p, m->bind.vni);
        put_be32(p + BIND_GENERATION_OFFSET, m->bind.generation);
        memcpy(p + BIND_KEY_OFFSET, m->bind.remote_key.b, DISCO_KEY_SIZE);
        memcpy(p + BIND_CHALLENGE_OFFSET, m->bind.challenge, DISCO_RELAY_CHALLENGE_SIZE);
        break;
    case DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST:
        memcpy(p, m->relay.client_keys, DISCO_RELAY_KEYS_SIZE);
        put_be32(p + ALLOC_REQUEST_GENERATION_OFFSET, m->generation);
        break;
    case DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE:
        put_be32(p, m->generation);
        p += ALLOC_RESPONSE_RELAY_OFFSET; /* fall through */
    case DISCO_CALL_ME_MAYBE_VIA:
        write_relay(p, &m->relay);
        break;
    default:
        break;
    }
    p = out + DISCO_MSG_HEADER_SIZE + head;
    for (size_t i = 0; i < eps; i++)
        if (write_endpoint(p + DISCO_ENDPOINT_SIZE * i, &m->endpoints[i]))
            return -1;
    return (int)(n + DISCO_MSG_HEADER_SIZE);
}
int disco_is_packet(const uint8_t *pkt, size_t n)
{
    return n >= BOX_OFFSET && memcmp(pkt, magic, sizeof magic) == 0;
}
int disco_envelope_parse(struct disco_envelope *out, const uint8_t *pkt, size_t n)
{
    if (!disco_is_packet(pkt, n))
        return -1;
    memcpy(&out->sender, pkt + SENDER_OFFSET, sizeof out->sender);
    out->nonce = pkt + NONCE_OFFSET;
    out->ciphertext = pkt + BOX_OFFSET;
    out->ciphertext_len = n - BOX_OFFSET;
    return 0;
}
int disco_seal(uint8_t *out, size_t cap, const struct disco_public *sender,
               const struct disco_shared *shared, const struct disco_msg *m)
{
    if (cap > DISCO_MAX_PACKET)
        cap = DISCO_MAX_PACKET;
    if (cap < DISCO_HEADER_SIZE)
        return -1;
    int n = disco_marshal(out + BOX_OFFSET, cap - DISCO_HEADER_SIZE, m);
    if (n < 0)
        return -1;
    memcpy(out, magic, sizeof magic);
    memcpy(out + SENDER_OFFSET, sender->b, DISCO_KEY_SIZE);
    random_bytes(out + NONCE_OFFSET, DISCO_NONCE_SIZE);
    crypto_box_seal_afternm(out + BOX_OFFSET, out + BOX_OFFSET, (size_t)n, out + NONCE_OFFSET,
                            shared->b);
    return n + DISCO_HEADER_SIZE;
}
static inline int open_envelope(struct disco_msg *m, const struct disco_envelope *envelope,
                                const struct disco_shared *shared, disco_plain_fn *tap,
                                const void *ctx)
{
    /* The event loop is single-threaded; keep large scratch off the stack. */
    static uint8_t plain[DISCO_MAX_PACKET - DISCO_HEADER_SIZE];
    size_t n = envelope->ciphertext_len;
    if (n < DISCO_TAG_SIZE + DISCO_MSG_HEADER_SIZE || n > DISCO_MAX_PACKET - BOX_OFFSET)
        return -1;
    if (crypto_box_open_afternm(plain, envelope->ciphertext, n, envelope->nonce, shared->b))
        return DISCO_ERR_AUTH;
    if (tap)
        tap(ctx, plain, n - DISCO_TAG_SIZE);
    int ret = disco_parse(m, plain, n - DISCO_TAG_SIZE);
    crypto_wipe(plain, n - DISCO_TAG_SIZE);
    return ret ? -1 : 0;
}
int disco_open_envelope(struct disco_msg *m, const struct disco_envelope *envelope,
                        const struct disco_shared *shared)
{
    return open_envelope(m, envelope, shared, NULL, NULL);
}

#ifndef UTS_OMIT_CAPTURE
int disco_open_envelope_tap(struct disco_msg *m, const struct disco_envelope *envelope,
                            const struct disco_shared *shared, disco_plain_fn *tap, const void *ctx)
{
    return open_envelope(m, envelope, shared, tap, ctx);
}
#endif

void disco_stream_destroy(struct disco_stream *s)
{
    crypto_box_stream_destroy(&s->box);
    crypto_wipe(s, sizeof *s);
}
void disco_stream_init(struct disco_stream *s, size_t total, disco_key_fn *key, void *ctx)
{
    disco_stream_destroy(s);
    s->total = total;
    s->key = key;
    s->ctx = ctx;
    s->failed = total < DISCO_HEADER_SIZE + PING_MIN_SIZE;
}
void disco_stream_feed(struct disco_stream *s, const uint8_t *p, size_t n)
{
    if (s->failed || n > s->total - s->used) {
        crypto_box_stream_destroy(&s->box);
        s->failed = 1;
        return;
    }
    if (s->used < DISCO_HEADER_SIZE) {
        size_t take = n < DISCO_HEADER_SIZE - s->used ? n : DISCO_HEADER_SIZE - s->used;
        memcpy(s->head + s->used, p, take);
        s->used += take;
        p += take;
        n -= take;
        if (s->used < DISCO_HEADER_SIZE)
            return;
        const struct disco_shared *shared =
            disco_is_packet(s->head, s->total) ? s->key(s->ctx, disco_stream_sender(s)) : NULL;
        if (!shared) {
            s->failed = 1;
            return;
        }
        s->shared = *shared;
        crypto_box_stream_init(&s->box, s->head + NONCE_OFFSET, shared->b);
    }
    size_t offset = s->used - DISCO_HEADER_SIZE;
    if (offset < sizeof s->prefix)
        memcpy(s->prefix + offset, p,
               n < sizeof s->prefix - offset ? n : sizeof s->prefix - offset);
    crypto_box_stream_update(&s->box, p, n);
    s->used += n;
}
const struct disco_public *disco_stream_sender(const struct disco_stream *s)
{
    return KEY_AT(struct disco_public, s->head + SENDER_OFFSET);
}
int disco_stream_end(struct disco_stream *s, struct disco_msg *m)
{
    size_t kept = s->total - DISCO_HEADER_SIZE < sizeof s->prefix ? s->total - DISCO_HEADER_SIZE
                                                                  : sizeof s->prefix;
    int rc =
        s->failed || s->used != s->total || crypto_box_stream_final(&s->box, s->head + BOX_OFFSET)
        ? -1
        : 0;
    if (!rc) {
        crypto_box_stream_prefix(s->prefix, s->prefix, kept, s->head + NONCE_OFFSET, s->shared.b);
        rc = disco_parse(m, s->prefix, kept) || m->type != DISCO_PING ? -1 : 0;
        m->padding += s->total - DISCO_HEADER_SIZE - kept;
    }
    disco_stream_destroy(s);
    return rc;
}

/* The packet's bytes from offset: the header, then the body and its zero padding,
 * enciphered. */
void disco_seal_stream_read(const struct disco_seal_stream *s, uint8_t *out, size_t n,
                            size_t offset)
{
    if (offset < sizeof s->head) {
        size_t take = sizeof s->head - offset;
        if (take > n)
            take = n;
        memcpy(out, s->head + offset, take);
        offset += take;
        out += take;
        n -= take;
    }
    if (!n)
        return;
    offset -= sizeof s->head;
    memset(out, 0, n);
    if (offset < sizeof s->body) {
        size_t take = sizeof s->body - offset;
        if (take > n)
            take = n;
        memcpy(out, s->body + offset, take);
    }
    crypto_box_stream_xor(out, out, n, offset, s->head + NONCE_OFFSET, s->key.b);
}
void disco_seal_stream_init(struct disco_seal_stream *s, const struct disco_public *sender,
                            const struct disco_shared *shared, const struct disco_msg *ping)
{
    memcpy(s->head, magic, sizeof magic);
    memcpy(s->head + SENDER_OFFSET, sender->b, DISCO_KEY_SIZE);
    random_bytes(s->head + NONCE_OFFSET, DISCO_NONCE_SIZE);
    s->key = *shared;
    s->body[DISCO_TYPE_OFFSET] = DISCO_PING;
    s->body[DISCO_VERSION_OFFSET] = 0;
    memcpy(s->body + DISCO_MSG_HEADER_SIZE, ping->txid, DISCO_TXID_SIZE);
    memcpy(s->body + DISCO_MSG_HEADER_SIZE + PING_NODE_OFFSET, ping->node_key.b, DISCO_KEY_SIZE);
    /* NaCl's tag precedes its ciphertext: authenticate a bounded first pass, so the
     * reader regenerates exactly the same ciphertext as the transport drains. */
    struct crypto_box_stream mac;
    uint8_t chunk[1024];
    crypto_box_stream_init(&mac, s->head + NONCE_OFFSET, s->key.b);
    size_t total = DISCO_PING_SIZE + ping->padding;
    for (size_t off = DISCO_HEADER_SIZE; off < total;) {
        size_t n = total - off < sizeof chunk ? total - off : sizeof chunk;
        disco_seal_stream_read(s, chunk, n, off);
        crypto_box_stream_update(&mac, chunk, n);
        off += n;
    }
    crypto_box_stream_tag(&mac, s->head + BOX_OFFSET);
}
