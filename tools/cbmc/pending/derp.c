/* DERP framing from the server, before and after the handshake: derp_feed over two reads of
 * at most 24 bytes each into a receive buffer of 40 to 48 bytes, with greeting-only and
 * fast-start connections. The reads cover a ServerKey frame (45 bytes) split anywhere, and
 * with frame lengths arbitrary up to the 1 MiB limit the small buffer drives every
 * oversized path (streamed RecvPacket, ServerInfo prefix, dropped packets). Crypto has no
 * body here, so a box opens or fails at random and plaintext is arbitrary.
 * cbmc-sources: src/proto/derp.c src/proto/json.c src/base/parse.c src/base/hex.c src/base/utf8.c
 * cbmc-flags: --unwind 50 --unwindset json_feed.0:25
 */
#include "proto/derp.h"
#include "../cbmc.h"

enum {
    READ_MAX = 24,
    CAPACITY_MAX = 48
};

static uint8_t *buffer;
static size_t capacity;
static const uint8_t *chunk;
static size_t chunk_len;

static int write_bytes(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    (void)p;
    (void)n;
    return nondet_int();
}
static void message(void *ctx, const struct derp_frame *f)
{
    (void)ctx;
    __CPROVER_assert(CBMC_WITHIN(f->body, f->len, buffer, capacity), "a frame borrows the buffer");
    if (f->type == DERP_RECV_PACKET)
        __CPROVER_assert(CBMC_WITHIN(f->peer.packet, f->peer.packet_len, buffer, capacity) &&
                             CBMC_WITHIN(f->peer.key, DERP_KEY_SIZE, buffer, capacity),
                         "a packet and its source borrow the buffer");
    if (f->type == DERP_PEER_GONE || f->type == DERP_PEER_PRESENT)
        __CPROVER_assert(CBMC_WITHIN(f->peer.key, DERP_KEY_SIZE, buffer, capacity),
                         "a peer key borrows the buffer");
    if (f->type == DERP_PONG && f->pong)
        __CPROVER_assert(CBMC_WITHIN(f->pong, DERP_PING_SIZE, buffer, capacity),
                         "pong data borrows the buffer");
}
static void large(void *ctx, const uint8_t *p, size_t n, size_t offset, size_t total)
{
    (void)ctx;
    __CPROVER_assert(CBMC_WITHIN(p, n, chunk, chunk_len), "a large chunk borrows the input");
    __CPROVER_assert(offset <= total && n <= total - offset, "a large chunk lies in its packet");
}

void harness(void)
{
    capacity = nondet_size_t();
    __CPROVER_assume(capacity >= DERP_MIN_CAPACITY && capacity <= CAPACITY_MAX);
    buffer = malloc(capacity);
    __CPROVER_assume(buffer != NULL);
    struct derp_cb cb = {write_bytes, message, nondet_bool() ? large : NULL};
    struct node_private key;
    struct derp d;
    derp_init(&d, &key, &cb, NULL, buffer, capacity);
    d.greeting_only = nondet_bool();
    struct node_public server;
    if (nondet_bool())
        derp_start(&d, &server);
    for (int i = 0; i < 2; i++) {
        chunk = cbmc_input(READ_MAX, &chunk_len);
        derp_feed(&d, chunk, chunk_len);
    }
}
