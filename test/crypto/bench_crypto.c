/* Per-packet cost of the crypto on the data and relay paths. Not a test: run it by hand on
 * the CPU you care about. `bench_crypto [milliseconds per row]`, default 300.
 * Rows: ChaCha20-Poly1305 seal, one-pass open and no-write open (crypto_aead.c); seal with
 * the key preset in its own EVP context, which is what a context per session would buy;
 * NaCl box seal and open with a precomputed key (disco and DERP control frames); BLAKE2s;
 * and the X25519 work of one WireGuard initiator handshake. open copies the sealed packet
 * into the work buffer first, as a receive would. */
#define _POSIX_C_SOURCE 200809L // NOLINT(cert-dcl37-c) -- a feature-test macro
#include "../support/bench.h"
#include "base/fmt.h"
#include "crypto/crypto.h"
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BOX_NONCE_SIZE 24
static const uint8_t key[32] = {1, 2, 3};
static uint8_t sealed[1420 + 16], work[1420 + 16], nonce[BOX_NONCE_SIZE];
static EVP_CIPHER_CTX *preset;

struct row {
    const char *name;
    size_t len;
    void (*prepare)(size_t len);
    void (*op)(size_t len, uint64_t i);
};
static void count_nonce(uint64_t i)
{
    memcpy(nonce + 4, &i, sizeof i);
}
static void aead_prepare(size_t len)
{
    memset(nonce, 0, sizeof nonce);
    memset(sealed, 0x5a, len);
    crypto_aead_seal(sealed, key, nonce, (struct crypto_bytes){sealed, len},
                     (struct crypto_bytes){0});
}
static void aead_seal(size_t len, uint64_t i)
{
    count_nonce(i);
    crypto_aead_seal(work, key, nonce, (struct crypto_bytes){work, len}, (struct crypto_bytes){0});
}
static void aead_open(size_t len, uint64_t i)
{
    (void)i;
    memcpy(work, sealed, len + 16);
    if (crypto_aead_open_scratch(work, key, nonce, len + 16))
        abort();
}
static void aead_open_no_write(size_t len, uint64_t i)
{
    (void)i;
    memcpy(work, sealed, len + 16);
    if (crypto_aead_open(work, key, nonce, (struct crypto_bytes){work, len + 16},
                         (struct crypto_bytes){0}))
        abort();
}
static void preset_seal(size_t len, uint64_t i)
{
    int n;
    count_nonce(i);
    if (!EVP_EncryptInit_ex2(preset, NULL, NULL, nonce, NULL) ||
        !EVP_EncryptUpdate(preset, work, &n, work, (int)len) ||
        !EVP_EncryptFinal_ex(preset, work + len, &n) ||
        !EVP_CIPHER_CTX_ctrl(preset, EVP_CTRL_AEAD_GET_TAG, 16, work + len))
        abort();
}
/* Keys a context once, and checks it seals exactly as crypto_aead_seal does. */
static void preset_prepare(size_t len)
{
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "ChaCha20-Poly1305", NULL);
    EVP_CIPHER_CTX_free(preset);
    preset = EVP_CIPHER_CTX_new();
    if (!cipher || !preset || !EVP_EncryptInit_ex2(preset, cipher, key, NULL, NULL))
        abort();
    EVP_CIPHER_free(cipher);
    aead_prepare(len);
    memset(work, 0x5a, len);
    preset_seal(len, 0);
    if (memcmp(work, sealed, len + 16))
        abort();
}
static void box_prepare(size_t len)
{
    memset(nonce, 0, sizeof nonce);
    memset(work, 0x5a, len);
    crypto_box_seal_afternm(sealed, work, len, nonce, key);
}
static void box_seal(size_t len, uint64_t i)
{
    count_nonce(i);
    crypto_box_seal_afternm(work, work, len, nonce, key);
}
static void box_open(size_t len, uint64_t i)
{
    (void)i;
    memcpy(work, sealed, len + 16);
    if (crypto_box_open_afternm(work, work, len + 16, nonce, key))
        abort();
}
static void blake2s(size_t len, uint64_t i)
{
    (void)i;
    if (crypto_blake2s(work, 32, NULL, 0, work, len))
        abort();
}
/* One initiator: an ephemeral key, then es and ss to send, ee and se on the response. */
static void x25519_handshake(size_t len, uint64_t i)
{
    (void)len;
    (void)i;
    crypto_x25519_base(work, work + 32);
    for (int k = 0; k < 4; k++)
        crypto_x25519(work + 64, work + 32, work);
}
static void no_prepare(size_t len)
{
    memset(work, 0x5a, sizeof work);
    (void)len;
}

struct running {
    const struct row *row;
    uint64_t i;
};
static uint64_t step(void *ctx)
{
    struct running *r = ctx;
    for (unsigned k = 0; k < 16; k++)
        r->row->op(r->row->len, r->i++);
    return 16;
}
static const struct row rows[] = {
    {"seal", 64, aead_prepare, aead_seal},
    {"seal", 576, aead_prepare, aead_seal},
    {"seal", 1280, aead_prepare, aead_seal},
    {"seal", 1420, aead_prepare, aead_seal},
    {"open", 64, aead_prepare, aead_open},
    {"open", 1420, aead_prepare, aead_open},
    {"open-no-write", 64, aead_prepare, aead_open_no_write},
    {"open-no-write", 1420, aead_prepare, aead_open_no_write},
    {"seal, key preset", 64, preset_prepare, preset_seal},
    {"seal, key preset", 1420, preset_prepare, preset_seal},
    {"box seal", 64, box_prepare, box_seal},
    {"box seal", 1420, box_prepare, box_seal},
    {"box open", 64, box_prepare, box_open},
    {"box open", 1420, box_prepare, box_open},
    {"blake2s", 1420, no_prepare, blake2s},
    {"x25519, 1 base + 4 DH", 0, no_prepare, x25519_handshake},
};
int main(int argc, char **argv)
{
    uint64_t row_ns = bench_row_ns(argc, argv);
    fd_printf(1, "| op | bytes | MB/s | ns/op |\n|---|---:|---:|---:|\n");
    for (size_t k = 0; k < sizeof rows / sizeof rows[0]; k++) {
        struct running r = {rows + k, 0};
        rows[k].prepare(rows[k].len);
        struct bench_result res = bench_run(row_ns, step, &r);
        double ns = bench_ns_per_unit(res);
        if (rows[k].len)
            printf("| %s | %zu | %.1f | %.0f |\n", rows[k].name, rows[k].len,
                   (double)rows[k].len * 1e3 / ns, ns);
        else
            printf("| %s | | | %.0f |\n", rows[k].name, ns);
    }
    EVP_CIPHER_CTX_free(preset);
    return 0;
}
