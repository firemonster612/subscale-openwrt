/* Tailscale controlbase client handshake and transport, without socket ownership.
 * Ported from control/controlbase. Copyright (c) Tailscale Inc & contributors
 * SPDX-License-Identifier: BSD-3-Clause */
#include "proto/ts2021.h"
#include "base/byte_sink.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/key.h"
#include "crypto/crypto.h"
#include "proto/noise.h"
#include <stdint.h>
#include <string.h>

static int rx_fail(struct ts2021 *s)
{
    if (s->ready)
        crypto_wipe(s->u.keys.rx, 32);
    else {
        crypto_wipe(&s->u, sizeof s->u);
        s->txfailed = 1;
    }
    s->rxfailed = 1;
    return -1;
}
int ts2021_init(struct ts2021 *s, const struct machine_private *machine,
                const struct machine_public *server, const struct machine_private *ephemeral,
                uint16_t version, uint8_t init[TS2021_INIT_SIZE])
{
    char prologue[40];
    uint8_t pub[32];
    /* Leave untouched receive pages uncommitted until bytes actually arrive. */
    s->used = 0;
    s->ready = s->rxfailed = s->txfailed = 0;
    memset(s->hash, 0, sizeof s->hash);
    struct noise *h = &s->u.hs.noise;
    noise_init(h, "Noise_IK_25519_ChaChaPoly_BLAKE2s");
    size_t n = fmt(prologue, sizeof prologue, "Tailscale Control Protocol v%u", (unsigned)version);
    noise_mix_hash(h, prologue, n);
    noise_mix_hash(h, server->b, 32);
    memcpy(s->u.hs.machine, machine->b, 32);
    memcpy(s->u.hs.ephemeral, ephemeral->b, 32);
    put_be16(init, version);
    init[2] = TS2021_MSG_INITIATION;
    put_be16(init + 3, TS2021_INIT_SIZE - TS2021_INIT_HEADER_SIZE);
    crypto_x25519_base(init + TS2021_INIT_HEADER_SIZE, ephemeral->b);
    noise_mix_hash(h, init + TS2021_INIT_HEADER_SIZE, 32);
    if (noise_mix_dh(h, ephemeral->b, server->b))
        return rx_fail(s);
    crypto_x25519_base(pub, machine->b);
    if (noise_encrypt_and_hash(h, init + 37, pub, 32) || noise_mix_dh(h, machine->b, server->b) ||
        noise_encrypt_and_hash(h, init + 85, 0, 0))
        return rx_fail(s);
    return 0;
}
static int response(struct ts2021 *s)
{
    struct noise *h = &s->u.hs.noise;
    uint8_t tx[32], rx[32];
    noise_mix_hash(h, s->rx + TS2021_HEADER_SIZE, 32);
    if (noise_mix_dh(h, s->u.hs.ephemeral, s->rx + TS2021_HEADER_SIZE) ||
        noise_mix_dh(h, s->u.hs.machine, s->rx + TS2021_HEADER_SIZE) ||
        noise_decrypt_and_hash(h, s->rx + 35, s->rx + 35, TS2021_TAG_SIZE))
        return rx_fail(s);
    memcpy(s->hash, h->h, 32);
    noise_split(h, tx, rx);
    crypto_wipe(&s->u, sizeof s->u);
    memcpy(s->u.keys.tx, tx, 32);
    memcpy(s->u.keys.rx, rx, 32);
    crypto_wipe(tx, 32);
    crypto_wipe(rx, 32);
    s->ready = 1;
    return 0;
}
/* controlbase uses big-endian transport counters, unlike Noise handshake nonces. */
static void transport_nonce(uint8_t out[12], uint64_t n)
{
    memset(out, 0, 4);
    for (unsigned i = 0; i < 8; i++)
        out[11 - i] = (uint8_t)(n >> (8 * i));
}
int ts2021_feed(struct ts2021 *s, const uint8_t *p, size_t n, byte_sink_fn *read, void *ctx)
{
    if (s->rxfailed)
        return -1;
    while (n) {
        size_t need = s->used < TS2021_HEADER_SIZE ? TS2021_HEADER_SIZE
                                                   : TS2021_HEADER_SIZE + be16(s->rx + 1);
        size_t take = need - s->used;
        if (take > n)
            take = n;
        memcpy(s->rx + s->used, p, take);
        s->used += take;
        p += take;
        n -= take;
        if (s->used < TS2021_HEADER_SIZE)
            continue;
        need = TS2021_HEADER_SIZE + be16(s->rx + 1);
        if ((!s->ready && (s->rx[0] != TS2021_MSG_RESPONSE || need != TS2021_RESPONSE_SIZE)) ||
            (s->ready &&
             (s->rx[0] != TS2021_MSG_RECORD || need < TS2021_RECORD_OVERHEAD ||
              need > TS2021_MAX_MESSAGE)))
            return rx_fail(s);
        if (s->used != need)
            continue;
        if (!s->ready) {
            if (response(s))
                return -1;
        } else {
            uint8_t nonce[12];
            if (s->u.keys.rxnonce == UINT64_MAX)
                return rx_fail(s);
            transport_nonce(nonce, s->u.keys.rxnonce++);
            if (crypto_aead_open(
                    s->rx + TS2021_HEADER_SIZE, s->u.keys.rx, nonce,
                    (struct crypto_bytes){s->rx + TS2021_HEADER_SIZE, need - TS2021_HEADER_SIZE},
                    (struct crypto_bytes){0}))
                return rx_fail(s);
            if (need > TS2021_RECORD_OVERHEAD &&
                read(ctx, s->rx + TS2021_HEADER_SIZE, need - TS2021_RECORD_OVERHEAD))
                return rx_fail(s);
        }
        s->used = 0;
    }
    return 0;
}
int ts2021_write(struct ts2021 *s, const uint8_t *p, size_t n, uint8_t scratch[TS2021_MAX_MESSAGE],
                 byte_sink_fn *write, void *ctx)
{
    if (!s->ready || s->txfailed)
        return -1;
    while (n) {
        uint8_t nonce[12];
        size_t take = n > TS2021_MAX_PLAINTEXT ? TS2021_MAX_PLAINTEXT : n;
        if (s->u.keys.txnonce == UINT64_MAX)
            goto fail;
        transport_nonce(nonce, s->u.keys.txnonce++);
        scratch[0] = TS2021_MSG_RECORD;
        put_be16(scratch + 1, (uint16_t)(take + TS2021_TAG_SIZE));
        crypto_aead_seal(scratch + TS2021_HEADER_SIZE, s->u.keys.tx, nonce,
                         (struct crypto_bytes){p, take}, (struct crypto_bytes){0});
        if (write(ctx, scratch, take + TS2021_RECORD_OVERHEAD))
            goto fail;
        p += take;
        n -= take;
    }
    return 0;
fail:
    crypto_wipe(s->u.keys.tx, 32);
    s->txfailed = 1;
    return -1;
}
void ts2021_close(struct ts2021 *s)
{
    crypto_wipe(s, sizeof *s);
    s->rxfailed = s->txfailed = 1;
}
