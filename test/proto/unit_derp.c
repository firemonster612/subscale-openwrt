/* Check bounded DERP assembly and streamed discards through derp_feed, and that a pong
 * the writer cannot take yet is dropped without failing the connection. */
#include "../support/check.h"
#include "base/bytes.h"
#include "base/key.h"
#include "proto/derp.h"
#include <string.h>

static unsigned messages;
static int write_result, writes;
static int writer(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    CHECK(n >= 5 && p[0] == DERP_PONG);
    writes++;
    return write_result;
}
static void message(void *ctx, const struct derp_frame *frame)
{
    (void)ctx;
    unsigned type = frame->type;
    size_t n = frame->len;
    if (type == DERP_PING)
        CHECK(n == 8);
    else if (type == DERP_HEALTH)
        CHECK(n == 4096);
    else if (type == DERP_SERVER_INFO)
        CHECK(n == 4056);
    else
        CHECK(type == DERP_KEEP_ALIVE && n == 0);
    messages++;
}
int main(void)
{
    struct derp d;
    uint8_t storage[4096], priv[32] = {1}, h[5], bytes[127] = {0};
    const struct derp_cb cb = {.message = message};
    derp_init(&d, KEY_AT(struct node_private, priv), &cb, NULL, storage, sizeof storage);
    d.state = DERP_READY;
    for (unsigned t = 0; t < 2; t++) {
        h[0] = t ? DERP_HEALTH : DERP_RECV_PACKET;
        size_t length = t ? DERP_MAX_FRAME : DERP_MAX_PACKET + 32;
        put_be32(h + 1, (uint32_t)length);
        CHECK(!derp_feed(&d, h, sizeof h));
        while (length) {
            size_t n = length < sizeof bytes ? length : sizeof bytes;
            CHECK(!derp_feed(&d, bytes, n));
            length -= n;
        }
        CHECK(messages == t);
        CHECK(d.dropped_packets == 1);
        h[0] = DERP_KEEP_ALIVE;
        put_be32(h + 1, 0);
        CHECK(!derp_feed(&d, h, sizeof h));
        CHECK(messages == 1 + t);
        messages = 0;
    }
    h[0] = DERP_RECV_PACKET;
    put_be32(h + 1, DERP_MAX_PACKET + 33);
    CHECK(derp_feed(&d, h, sizeof h) == DERP_SIZE);
    derp_destroy(&d);

    /* The discarded ciphertext tail still participates in authentication.
     * Rate fields in the retained JSON prefix apply only after that check. */
    static uint8_t plain[8192], wire[24 + 16 + sizeof plain];
    const char prefix[] =
        "{\"TokenBucketBytesPerSecond\":123,\"TokenBucketBytesBurst\":456,\"padding\":\"";
    memset(plain, 'x', sizeof plain);
    memcpy(plain, prefix, sizeof prefix - 1);
    memcpy(plain + sizeof plain - 2, "\"}", 2);
    for (unsigned corrupt = 0; corrupt < 2; corrupt++) {
        derp_init(&d, KEY_AT(struct node_private, priv), &cb, NULL, storage, sizeof storage);
        d.state = DERP_INFO_SENT;
        memcpy(d.shared_key, priv, 32);
        crypto_box_seal_afternm(wire + 24, plain, sizeof plain, wire, priv);
        wire[sizeof wire - 1] ^= (uint8_t)corrupt;
        h[0] = DERP_SERVER_INFO;
        put_be32(h + 1, sizeof wire);
        CHECK(!derp_feed(&d, h, sizeof h));
        int rc = 0;
        for (size_t i = 0; i < sizeof wire; i++)
            rc = derp_feed(&d, wire + i, 1);
        /* ServerInfo decrypts a retained prefix sixteen bytes to the left of
         * its ciphertext. SIMD stream implementations need not support that overlap. */
        if (!corrupt)
            CHECK(!memcmp(storage + 24, plain, sizeof storage - 40));
        CHECK(rc == (corrupt ? DERP_AUTH : 0));
        CHECK(d.state == (corrupt ? DERP_INFO_SENT : DERP_READY));
        CHECK(d.rate == (corrupt ? 0 : 123) && d.burst == (corrupt ? 0 : 456));
        derp_destroy(&d);
    }

    /* Go answers pings best effort: a writer still holding a frame (1) drops the pong. */
    const struct derp_cb pings = {.write = writer, .message = message};
    uint8_t ping[13] = {DERP_PING, 0, 0, 0, 8, 's', 't', 'a', 'l', 'l', 'e', 'd', '!'};
    for (write_result = 1; write_result >= -1; write_result -= 2) {
        derp_init(&d, KEY_AT(struct node_private, priv), &pings, NULL, storage, sizeof storage);
        d.state = DERP_READY;
        messages = writes = 0;
        int rc = derp_feed(&d, ping, sizeof ping);
        CHECK(writes == 1 && rc == (write_result > 0 ? 0 : DERP_IO));
        CHECK(messages == (write_result > 0));
        derp_destroy(&d);
    }
    return 0;
}
