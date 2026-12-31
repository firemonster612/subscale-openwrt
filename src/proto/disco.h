/* Bounded discovery messages and authenticated NaCl packet framing. */
#ifndef SUBSCALE_DISCO_H
#define SUBSCALE_DISCO_H
#include "base/key.h"
#include "base/netaddr.h"
#include "crypto/crypto.h"
#define DISCO_MAX_PACKET 65507
#define DISCO_MAX_ENDPOINTS 64
#define DISCO_KEY_SIZE 32
#define DISCO_TXID_SIZE 12
#define DISCO_RELAY_CLIENTS 2
#define DISCO_RELAY_CHALLENGE_SIZE 32
#define DISCO_ERR_LIMIT (-2)
#define DISCO_ERR_AUTH (-3)
enum {
    DISCO_MAGIC_SIZE = 6,
    DISCO_NONCE_SIZE = 24,
    DISCO_TAG_SIZE = 16,
    DISCO_HEADER_SIZE = DISCO_MAGIC_SIZE + DISCO_KEY_SIZE + DISCO_NONCE_SIZE + DISCO_TAG_SIZE,
    DISCO_TYPE_OFFSET = 0,
    DISCO_VERSION_OFFSET,
    DISCO_MSG_HEADER_SIZE,
    DISCO_PING_SIZE = DISCO_HEADER_SIZE + DISCO_MSG_HEADER_SIZE + DISCO_TXID_SIZE + DISCO_KEY_SIZE,
    DISCO_IP_SIZE = 16,
    DISCO_ENDPOINT_SIZE = DISCO_IP_SIZE + sizeof(uint16_t),
    DISCO_RELAY_KEYS_SIZE = DISCO_RELAY_CLIENTS * DISCO_KEY_SIZE,
    DISCO_RELAY_SIZE =
        DISCO_KEY_SIZE + DISCO_RELAY_KEYS_SIZE + 3 * sizeof(uint64_t) + sizeof(uint32_t),
    DISCO_ALLOC_RESPONSE_SIZE = sizeof(uint32_t) + DISCO_RELAY_SIZE,
    DISCO_MAX_SEALED = DISCO_HEADER_SIZE + DISCO_MSG_HEADER_SIZE + DISCO_ALLOC_RESPONSE_SIZE +
        DISCO_ENDPOINT_SIZE * DISCO_MAX_ENDPOINTS
};
enum disco_type {
    DISCO_PING = 1,
    DISCO_PONG,
    DISCO_CALL_ME_MAYBE,
    DISCO_BIND_UDP_RELAY_ENDPOINT,
    DISCO_BIND_UDP_RELAY_ENDPOINT_CHALLENGE,
    DISCO_BIND_UDP_RELAY_ENDPOINT_ANSWER,
    DISCO_CALL_ME_MAYBE_VIA,
    DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST,
    DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE
};
struct disco_relay {
    struct disco_public server_key, client_keys[DISCO_RELAY_CLIENTS];
    uint64_t lamport_id, bind_lifetime, steady_state_lifetime;
    uint32_t vni;
};
struct disco_bind {
    uint32_t vni, generation;
    struct disco_public remote_key;
    uint8_t challenge[DISCO_RELAY_CHALLENGE_SIZE];
};
/* Lifetimes retain signed Go duration bits, in nanoseconds. Request client
 * keys live in relay.client_keys; Pong uses endpoints[0]. A message carries a relay
 * endpoint or a bind, never both, so the two share storage. */
struct disco_msg {
    uint8_t type, txid[DISCO_TXID_SIZE];
    struct node_public node_key; /* zero when a Ping carries none */
    union {
        struct disco_relay relay; /* CallMeMaybeVia and the Allocate messages */
        struct disco_bind bind;   /* the three Bind messages */
    };
    uint32_t generation;
    size_t padding, nendpoints;
    struct netaddr endpoints[DISCO_MAX_ENDPOINTS];
};
/* Parse returns 0 and marshal returns the byte count on success. Both return
 * DISCO_ERR_LIMIT for an oversized relay endpoint list and -1 for invalid input.
 * Only nendpoints entries are valid. Unused endpoint storage is untouched. */
int disco_parse(struct disco_msg *m, const uint8_t *p, size_t n);
/* Clear every field but the endpoint storage, which stays untouched, and set the type. */
void disco_msg_reset(struct disco_msg *m, enum disco_type type);
int disco_marshal(uint8_t *out, size_t cap, const struct disco_msg *m);
/* Seal draws a fresh nonce and returns packet length/-1. Open authenticates
 * before parsing and returns 0/-1. Open uses shared single-thread scratch. */
int disco_seal(uint8_t *out, size_t cap, const struct disco_public *sender,
               const struct disco_shared *shared, const struct disco_msg *m);
/* The checked wrapper. Nonce and ciphertext borrow the input datagram. */
struct disco_envelope {
    struct disco_public sender;
    const uint8_t *nonce, *ciphertext;
    size_t ciphertext_len;
};
/* Wrapper detection alone does not authenticate. */
int disco_is_packet(const uint8_t *pkt, size_t n);
int disco_envelope_parse(struct disco_envelope *out, const uint8_t *pkt, size_t n);
typedef void disco_plain_fn(const void *ctx, const uint8_t *plain, size_t len);
int disco_open_envelope(struct disco_msg *m, const struct disco_envelope *envelope,
                        const struct disco_shared *shared);
#ifndef UTS_OMIT_CAPTURE
int disco_open_envelope_tap(struct disco_msg *m, const struct disco_envelope *envelope,
                            const struct disco_shared *shared, disco_plain_fn *tap,
                            const void *ctx);
#else
static inline int disco_open_envelope_tap(struct disco_msg *m,
                                          const struct disco_envelope *envelope,
                                          const struct disco_shared *shared, disco_plain_fn *tap,
                                          const void *ctx)
{
    (void)tap;
    (void)ctx;
    return disco_open_envelope(m, envelope, shared);
}
#endif
static inline int disco_open(struct disco_msg *m, const uint8_t *pkt, size_t n,
                             const struct disco_shared *shared)
{
    struct disco_envelope envelope;
    if (disco_envelope_parse(&envelope, pkt, n))
        return -1;
    return disco_open_envelope(m, &envelope, shared);
}

/* Incremental open of a packet too large to hold, such as a padded Ping from
 * `tailscale ping --size` arriving over DERP. Keeps the 78-byte header and the
 * Ping's bounded fields, authenticates every byte, and counts the padding.
 * Only Pings stream; other types are refused. */
typedef const struct disco_shared *disco_key_fn(void *ctx, const struct disco_public *sender);
struct disco_stream {
    struct crypto_box_stream box;
    disco_key_fn *key;
    void *ctx;
    size_t used, total;
    struct disco_shared shared;
    uint8_t head[DISCO_HEADER_SIZE], prefix[DISCO_PING_SIZE - DISCO_HEADER_SIZE], failed;
};
/* total is the whole packet length. key returns the shared key for the
 * sender, or NULL to refuse it; feed calls it once the header is complete. */
void disco_stream_init(struct disco_stream *s, size_t total, disco_key_fn *key, void *ctx);
/* Cancel an incomplete stream, including when its transport closes. */
void disco_stream_destroy(struct disco_stream *s);
void disco_stream_feed(struct disco_stream *s, const uint8_t *p, size_t n);
/* The sender's key, once the header has arrived. */
const struct disco_public *disco_stream_sender(const struct disco_stream *s);
/* After exactly total bytes: 0 with the authenticated Ping in m, or -1. */
int disco_stream_end(struct disco_stream *s, struct disco_msg *m);

/* The sending side: a padded Ping sealed piece by piece, holding only the header, the
 * Ping's own fields and the key, never the padding. */
struct disco_seal_stream {
    uint8_t head[DISCO_HEADER_SIZE], body[DISCO_PING_SIZE - DISCO_HEADER_SIZE];
    struct disco_shared key;
};
/* Seal ping, a Ping with a node key, from sender under shared. The packet is
 * DISCO_PING_SIZE + ping->padding bytes. */
void disco_seal_stream_init(struct disco_seal_stream *s, const struct disco_public *sender,
                            const struct disco_shared *shared, const struct disco_msg *ping);
/* n bytes of the sealed packet, from offset. */
void disco_seal_stream_read(const struct disco_seal_stream *s, uint8_t *out, size_t n,
                            size_t offset);
#endif
