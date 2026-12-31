/* Sans-IO DERP client framing, authentication and server messages. */
#ifndef SUBSCALE_DERP_H
#define SUBSCALE_DERP_H
#include "base/byte_sink.h"
#include "base/key.h"
#include "crypto/crypto.h"
#include <stddef.h>
#include <stdint.h>
enum {
    DERP_MAX_PACKET = 65536,
    DERP_MAX_FRAME = 1048576,
    DERP_MAX_SERVER_KEY_FRAME = 1024, /* the first frame, before the server is known */
    DERP_KEY_SIZE = 32,
    /* A frame's type byte and big-endian length; a SendPacket's destination key follows. */
    DERP_FRAME_HEADER = 5,
    DERP_SEND_HEADER = DERP_FRAME_HEADER + DERP_KEY_SIZE,
    /* The ServerKey frame: an 8-byte magic, then the server's public key. */
    DERP_MAGIC_SIZE = 8,
    DERP_SERVER_KEY_SIZE = DERP_MAGIC_SIZE + DERP_KEY_SIZE,
    /* A NaCl box on the wire: its nonce, then the 16-byte tag and the ciphertext. */
    DERP_NONCE_SIZE = 24,
    DERP_BOX_TAG_SIZE = 16,
    DERP_BOX_OVERHEAD = DERP_NONCE_SIZE + DERP_BOX_TAG_SIZE,
    DERP_PING_SIZE = 8, /* a Ping's or Pong's data, and also a Restarting's two durations */
    DERP_PONG_FRAME = DERP_FRAME_HEADER + DERP_PING_SIZE,
    DERP_MIN_CAPACITY = 40 /* holds the ServerKey frame and a sealed ServerInfo's overhead */
};
_Static_assert(DERP_MIN_CAPACITY >= DERP_SERVER_KEY_SIZE && DERP_MIN_CAPACITY >= DERP_BOX_OVERHEAD,
               "the buffer holds the ServerKey frame and the box overhead");
/* What fails a connection; every DERP function returns one, sticky once returned. */
enum derp_error {
    DERP_PROTOCOL = -40,
    DERP_AUTH = -41,
    DERP_SIZE = -42,
    DERP_IO = -43
};
/* Frame types (derp.FrameType). */
enum derp_frame_type {
    DERP_SERVER_KEY = 1,
    DERP_CLIENT_INFO = 2,
    DERP_SERVER_INFO = 3,
    DERP_SEND_PACKET = 4,
    DERP_RECV_PACKET = 5,
    DERP_KEEP_ALIVE = 6,
    DERP_NOTE_PREFERRED = 7,
    DERP_PEER_GONE = 8,
    DERP_PEER_PRESENT = 9,
    DERP_FORWARD_PACKET = 10,
    DERP_PING = 18,
    DERP_PONG = 19,
    DERP_HEALTH = 20,
    DERP_RESTARTING = 21
};
enum {
    DERP_GONE_DISCONNECTED = 0,
    DERP_GONE_NOT_HERE = 1
};
enum __attribute__((packed)) derp_state {
    DERP_AWAIT_KEY = 0,
    DERP_INFO_SENT = 1,
    DERP_READY = 2
};
/* One checked frame, borrowing the decoder's buffer through the callback. */
struct derp_frame {
    unsigned type;
    const uint8_t *body;
    size_t len;
    union {
        struct {
            const struct node_public *key;
            const uint8_t *packet;
            size_t packet_len;
            uint8_t reason;
        } peer;
        struct {
            uint32_t reconnect_ms, try_ms;
        } restarting;
        const uint8_t *pong; /* NULL for a PONG with excess data. */
    };
};
struct derp_cb {
    /* 0 when all n bytes were taken. Anything else fails the connection, except that 1,
     * nothing taken while an earlier frame is still queued, drops an automatic pong. */
    byte_sink_fn *write;
    /* Message payloads borrow the receive buffer until this callback returns.
     * SERVER_INFO is authenticated JSON; other payloads retain wire framing.
     * PING is answered, best effort, before delivery. Unknown frames vanish. */
    void (*message)(void *ctx, const struct derp_frame *frame);
    /* Optional. A RecvPacket larger than the buffer streams through here in
     * order instead of being dropped: payload bytes [offset, offset+n) of
     * total, the 32-byte source key first. The chunks borrow the input. */
    void (*large)(void *ctx, const uint8_t *p, size_t n, size_t offset, size_t total);
};
struct derp {
    struct derp_cb cb;
    void *ctx;
    struct node_private private_key;
    struct node_public public_key;
    uint8_t shared_key[DERP_KEY_SIZE];
    struct node_public server_key;
    uint8_t header[DERP_FRAME_HEADER];
    enum derp_state state;
    uint8_t greeting_only;
    size_t head_used, used;
    uint32_t length;
    uint64_t rate, burst;     /* ServerInfo bytes/second and bytes; zero rate is unlimited. */
    uint32_t dropped_packets; /* Oversized RecvPackets consumed without a large callback. */
    struct crypto_box_stream info;
    enum derp_error error;
    uint8_t *buffer;
    size_t capacity;
};
/* Storage is exclusive, at least DERP_MIN_CAPACITY bytes. Oversized packets go to large, or
 * are counted and discarded without it; other messages deliver at most capacity bytes. ServerInfo's whole
 * ciphertext is authenticated, but only its first capacity-40 JSON bytes are
 * parsed/delivered. Rate fields beyond that prefix remain zero; a value cut at
 * the boundary is ignored. Initialize without clearing untouched BSS pages. */
void derp_init(struct derp *d, const struct node_private *private_key, const struct derp_cb *cb,
               void *ctx, uint8_t *buffer, size_t capacity);
int derp_feed(struct derp *d, const uint8_t *p, size_t n);
/* Fast start: send ClientInfo to a server key already known, without waiting for the
 * server's key frame, which is then ignored. */
int derp_start(struct derp *d, const struct node_public *server_key);
/* Writes consume all bytes or fail. Calls do not retain the packet. */
int derp_send(struct derp *d, const struct node_public *dst, const uint8_t *p, size_t n);
int derp_note_preferred(struct derp *d, int preferred);
int derp_ping(struct derp *d, const uint8_t data[DERP_PING_SIZE]);
void derp_destroy(struct derp *d);
/* The server's public key from its handshake, for DERP diagnostics. */
const struct node_public *derp_server_key(const struct derp *d);
#endif
