/* Reviewer regressions for interrupted and unauthenticated protocol streams. */
#include "../support/check.h"
#include "base/key.h"
#include "crypto/crypto.h"
#include "proto/derp.h"
#include "proto/disco.h"

static int sink(void *ctx, const uint8_t *p, size_t n)
{
    (void)p;
    (void)n;
    (void)ctx;
    return 0;
}

static void test_low_order_server_key(void)
{
    uint8_t key[32] = {1}, buffer[128];
    uint8_t server[45] = {
        DERP_SERVER_KEY, 0, 0, 0, 40, 'D', 'E', 'R', 'P', 0xf0, 0x9f, 0x94, 0x91, 1};
    struct derp d;
    const struct derp_cb cb = {.write = sink};
    derp_init(&d, KEY_AT(struct node_private, key), &cb, NULL, buffer, sizeof buffer);
    CHECK_INT(derp_feed(&d, server, sizeof server), DERP_AUTH); /* rejected, not aborted */
    derp_destroy(&d);
    crypto_x25519_base(server + 13, key);
    derp_init(&d, KEY_AT(struct node_private, key), &cb, NULL, buffer, sizeof buffer);
    CHECK(!derp_feed(&d, server, sizeof server)); /* a valid key after the rejection */
    derp_destroy(&d);
}

static const struct disco_shared *shared(void *ctx, const struct disco_public *sender)
{
    (void)sender;
    return ctx;
}

static void test_interrupted_streams(void)
{
    uint8_t key[32] = {1}, nonce[24] = {0}, tag[16];
    uint8_t server[45] = {DERP_SERVER_KEY, 0, 0, 0, 40, 'D', 'E', 'R', 'P', 0xf0, 0x9f, 0x94, 0x91};
    uint8_t partial[45] = {DERP_SERVER_INFO, 0, 0, 16, 0};
    uint8_t head[78] = {'T', 'S', 0xf0, 0x9f, 0x92, 0xac};
    struct derp ds[4];
    uint8_t buffers[4][128];
    const struct derp_cb cb = {.write = sink};
    crypto_x25519_base(server + 13, key);
    for (size_t i = 0; i < 4; i++) {
        derp_init(&ds[i], KEY_AT(struct node_private, key), &cb, NULL, buffers[i],
                  sizeof buffers[i]);
        CHECK(!derp_feed(&ds[i], server, sizeof server));
        CHECK(!derp_feed(&ds[i], partial, sizeof partial)); /* a partial ServerInfo waits */
        derp_destroy(&ds[i]);
    }
    struct disco_stream ss[4];
    struct disco_msg m;
    for (size_t i = 0; i < 4; i++) {
        disco_stream_init(&ss[i], 4096, shared, key);
        disco_stream_feed(&ss[i], head, sizeof head);
        CHECK_INT(disco_stream_end(&ss[i], &m), -1); /* an incomplete disco message */
    }
    struct crypto_box_stream next[2];
    for (size_t i = 0; i < 2; i++)
        crypto_box_stream_init(&next[i], nonce, key);
    for (size_t i = 0; i < 2; i++) {
        crypto_box_stream_tag(&next[i], tag);
        CHECK(!crypto_box_open_afternm(NULL, tag, sizeof tag, nonce, key));
    }
}

int main(void)
{
    test_low_order_server_key();
    test_interrupted_streams();
    return 0;
}
