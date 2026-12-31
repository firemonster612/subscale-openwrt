/* Box rejects low-order keys and releases exhausted stream slots for reuse. */
#include "kat.h"

static void test_low_order_key(void)
{
    uint8_t key[32] = {1}, peer[32] = {1}, shared[32], zero[32] = {0};
    CHECK_ROW("low-order box key rejected and wiped",
              crypto_box_beforenm(shared, peer, key) == -1 && !memcmp(shared, zero, sizeof shared));
    crypto_x25519(peer, key, peer);
    CHECK_ROW("low-order aliased X25519 yields zero", !memcmp(peer, zero, sizeof peer));
    crypto_x25519_base(peer, key);
    CHECK_ROW("valid box key after rejection", !crypto_box_beforenm(shared, peer, key));
}

/* A context holds its whole state, so contexts abandoned mid-stream, as a failed file read
 * abandons its hash, leave nothing behind, however many there are. */
static void test_abandoned_contexts(void)
{
    uint8_t digest[32], key[32] = {1}, nonce[24] = {0}, tag[16], sealed[16];
    crypto_sha256_ctx abandoned[17];
    for (size_t i = 0; i < sizeof abandoned / sizeof abandoned[0]; i++) {
        crypto_sha256_init(&abandoned[i]);
        crypto_sha256_update(&abandoned[i], "ab", 2);
    }
    crypto_sha256_ctx hash;
    crypto_sha256_init(&hash);
    crypto_sha256_update(&hash, "abc", 3);
    crypto_sha256_final(&hash, digest);
    kat_equal_hex(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                  "SHA256 after abandoned contexts");
    struct crypto_box_stream streams[17];
    for (size_t i = 0; i < sizeof streams / sizeof streams[0]; i++)
        crypto_box_stream_init(&streams[i], nonce, key);
    struct crypto_box_stream box;
    crypto_box_stream_init(&box, nonce, key);
    crypto_box_stream_tag(&box, tag);
    crypto_box_seal_afternm(sealed, NULL, 0, nonce, key);
    CHECK_ROW("box stream after abandoned streams", !memcmp(tag, sealed, sizeof tag));
}

int main(void)
{
    test_low_order_key();
    test_abandoned_contexts();
    return 0;
}
