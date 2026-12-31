/* tka.DisablementKDF: Argon2i (version 0x13) of a disablement secret with 4 passes over
 * 16 MiB in 4 lanes, as golang.org/x/crypto/argon2.Key computes it. The lanes run one after
 * another; Go runs them in parallel, which gives the same blocks. libsodium's Argon2i takes
 * one lane and a 16-byte salt, so it cannot. Ported from golang.org/x/crypto/argon2,
 * Copyright 2017 The Go Authors. SPDX-License-Identifier: BSD-3-Clause */
#include "crypto/crypto.h"
#include "tka/tka.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

enum {
    PASSES = 4,
    LANES = 4,
    SYNC_POINTS = 4,
    WORDS = 128, /* 64-bit words per 1 KiB block */
    BLOCKS = TKA_KDF_MEMORY / (8 * WORDS),
    LANE_BLOCKS = BLOCKS / LANES,
    SEGMENT = LANE_BLOCKS / SYNC_POINTS,
    VERSION = 0x13,
    ARGON2I = 1
};
typedef uint64_t block[WORDS];

static const char salt[] = "tailscale network-lock disablement salt";

static void le32(uint8_t out[4], uint32_t v)
{
    for (unsigned i = 0; i < 4; i++)
        out[i] = (uint8_t)(v >> (8 * i));
}

/* blake2bHash: the variable-length H' of RFC 9106. */
static void hash_long(uint8_t *out, size_t outlen, const uint8_t *in, size_t n)
{
    crypto_blake2b_ctx c;
    uint8_t len[4], buf[64];
    le32(len, (uint32_t)outlen);
    crypto_blake2b_init(&c, outlen <= 64 ? outlen : 64);
    crypto_blake2b_update(&c, len, 4);
    crypto_blake2b_update(&c, in, n);
    if (outlen <= 64) {
        crypto_blake2b_final(&c, out);
        return;
    }
    crypto_blake2b_final(&c, buf);
    for (; outlen > 64; out += 32, outlen -= 32) {
        memcpy(out, buf, 32);
        crypto_blake2b_init(&c, 64);
        crypto_blake2b_update(&c, buf, 64);
        crypto_blake2b_final(&c, buf);
    }
    memcpy(out, buf, outlen); /* the last 64 bytes; blocks are whole multiples of 64 */
}

static uint64_t rotr(uint64_t v, unsigned n)
{
    return v >> n | v << (64 - n);
}

#define MUL(x, y) (2 * (uint64_t)(uint32_t)(x) * (uint32_t)(y))
static void g(uint64_t *v, unsigned a, unsigned b, unsigned c, unsigned d)
{
    v[a] += v[b] + MUL(v[a], v[b]);
    v[d] = rotr(v[d] ^ v[a], 32);
    v[c] += v[d] + MUL(v[c], v[d]);
    v[b] = rotr(v[b] ^ v[c], 24);
    v[a] += v[b] + MUL(v[a], v[b]);
    v[d] = rotr(v[d] ^ v[a], 16);
    v[c] += v[d] + MUL(v[c], v[d]);
    v[b] = rotr(v[b] ^ v[c], 63);
}

/* blamkaGeneric on the 16 words of t at idx. */
static void round16(uint64_t *t, const unsigned idx[16])
{
    uint64_t v[16];
    for (unsigned i = 0; i < 16; i++)
        v[i] = t[idx[i]];
    g(v, 0, 4, 8, 12);
    g(v, 1, 5, 9, 13);
    g(v, 2, 6, 10, 14);
    g(v, 3, 7, 11, 15);
    g(v, 0, 5, 10, 15);
    g(v, 1, 6, 11, 12);
    g(v, 2, 7, 8, 13);
    g(v, 3, 4, 9, 14);
    for (unsigned i = 0; i < 16; i++)
        t[idx[i]] = v[i];
}

/* processBlockGeneric: out = (xor ? out : 0) ^ in1 ^ in2 ^ P(in1 ^ in2). */
static void process(uint64_t *out, const uint64_t *in1, const uint64_t *in2, int xor)
{
    block t;
    unsigned idx[16];
    for (unsigned i = 0; i < WORDS; i++)
        t[i] = in1[i] ^ in2[i];
    for (unsigned i = 0; i < WORDS; i += 16) {
        for (unsigned k = 0; k < 16; k++)
            idx[k] = i + k;
        round16(t, idx);
    }
    for (unsigned i = 0; i < 16; i += 2) {
        for (unsigned k = 0; k < 8; k++) {
            idx[(size_t)2 * k] = 16 * k + i;
            idx[(size_t)2 * k + 1] = 16 * k + i + 1;
        }
        round16(t, idx);
    }
    for (unsigned i = 0; i < WORDS; i++)
        out[i] = (xor? out[i] : 0) ^ in1[i] ^ in2[i] ^ t[i];
}

/* indexAlpha and phi for Argon2i with LANES lanes. */
static uint32_t index_alpha(uint64_t rand, uint32_t n, uint32_t slice, uint32_t lane,
                            uint32_t index)
{
    uint32_t ref = n == 0 && slice == 0 ? lane : (uint32_t)(rand >> 32) % LANES;
    uint32_t m = 3 * SEGMENT, s = ((slice + 1) % SYNC_POINTS) * SEGMENT;
    if (lane == ref)
        m += index;
    if (n == 0) {
        m = slice * SEGMENT;
        s = 0;
        if (slice == 0 || lane == ref)
            m += index;
    }
    if (index == 0 || lane == ref)
        m--;
    uint64_t p = rand & 0xffffffff;
    p = p * p >> 32;
    p = p * m >> 32;
    return ref * LANE_BLOCKS + (uint32_t)(((uint64_t)s + m - (p + 1)) % LANE_BLOCKS);
}

static void segment(block *b, uint32_t n, uint32_t slice, uint32_t lane)
{
    block addresses, in = {n, lane, slice, BLOCKS, PASSES, ARGON2I}, zero = {0};
    uint32_t index = 0;
    if (n == 0 && slice == 0) {
        index = 2; /* the first two blocks are from the initial hash */
        in[6]++;
        process(addresses, in, zero, 0);
        process(addresses, addresses, zero, 0);
    }
    uint32_t offset = lane * LANE_BLOCKS + slice * SEGMENT + index;
    for (; index < SEGMENT; index++, offset++) {
        uint32_t prev = offset - 1 + (index == 0 && slice == 0 ? LANE_BLOCKS : 0);
        if (index % WORDS == 0) {
            in[6]++;
            process(addresses, in, zero, 0);
            process(addresses, addresses, zero, 0);
        }
        uint32_t ref = index_alpha(addresses[index % WORDS], n, slice, lane, index);
        process(b[offset], b[prev], b[ref], 1);
    }
}

/* initHash then initBlocks: H0 and the first two blocks of every lane. */
static void init_blocks(block *b, const uint8_t *secret, size_t n)
{
    crypto_blake2b_ctx c;
    uint8_t params[24], len[4], h0[72], bytes[8 * WORDS];
    const uint32_t values[] = {LANES, 32, TKA_KDF_MEMORY / 1024, PASSES, VERSION, ARGON2I};
    for (size_t i = 0; i < 6; i++)
        le32(params + 4 * i, values[i]);
    crypto_blake2b_init(&c, 64);
    crypto_blake2b_update(&c, params, sizeof params);
    le32(len, (uint32_t)n);
    crypto_blake2b_update(&c, len, 4);
    crypto_blake2b_update(&c, secret, n);
    le32(len, sizeof salt - 1);
    crypto_blake2b_update(&c, len, 4);
    crypto_blake2b_update(&c, salt, sizeof salt - 1);
    le32(len, 0);
    crypto_blake2b_update(&c, len, 4); /* no key */
    crypto_blake2b_update(&c, len, 4); /* no associated data */
    crypto_blake2b_final(&c, h0);
    for (uint32_t lane = 0; lane < LANES; lane++) {
        le32(h0 + 68, lane);
        for (uint32_t i = 0; i < 2; i++) {
            le32(h0 + 64, i);
            hash_long(bytes, sizeof bytes, h0, sizeof h0);
            for (unsigned w = 0; w < WORDS; w++) {
                uint64_t v = 0;
                for (unsigned k = 0; k < 8; k++)
                    v |= (uint64_t)bytes[8 * w + k] << (8 * k);
                b[lane * LANE_BLOCKS + i][w] = v;
            }
        }
    }
    crypto_wipe(h0, sizeof h0);
    crypto_wipe(bytes, sizeof bytes);
}

int tka_disablement_kdf(uint8_t out[32], const uint8_t *secret, size_t n)
{
    block *b =
        mmap(NULL, TKA_KDF_MEMORY, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t bytes[8 * WORDS];
    if (b == MAP_FAILED)
        return TKA_EIO;
    init_blocks(b, secret, n);
    for (uint32_t pass = 0; pass < PASSES; pass++)
        for (uint32_t slice = 0; slice < SYNC_POINTS; slice++)
            for (uint32_t lane = 0; lane < LANES; lane++)
                segment(b, pass, slice, lane);
    /* extractKey: the last block of every lane, XORed, hashed to 32 bytes. */
    for (uint32_t lane = 0; lane + 1 < LANES; lane++)
        for (unsigned w = 0; w < WORDS; w++)
            b[BLOCKS - 1][w] ^= b[lane * LANE_BLOCKS + LANE_BLOCKS - 1][w];
    for (unsigned w = 0; w < WORDS; w++)
        for (unsigned k = 0; k < 8; k++)
            bytes[8 * w + k] = (uint8_t)(b[BLOCKS - 1][w] >> (8 * k));
    hash_long(out, 32, bytes, sizeof bytes);
    munmap(b, TKA_KDF_MEMORY);
    crypto_wipe(bytes, sizeof bytes);
    return 0;
}
